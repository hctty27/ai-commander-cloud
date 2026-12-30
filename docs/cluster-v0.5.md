# Cloud v0.5.0 implementation contract

The release target is a real multi-node Cloud, not two independent single-node
processes. This document describes gates for implementation, not features already
available. For the configuration and local drain procedure, see [cluster deployment](cluster-deployment.md). A deployment must never start two ordinary Cloud processes against the
same PostgreSQL database merely by bypassing the existing exclusive locks.

## Deployment and compatibility

- SQLite remains a single-instance mode; PostgreSQL remains usable in standalone
  mode without a message broker.
- Cluster mode uses PostgreSQL for durable authority, NATS for cross-node
  requests/control notifications, and a health-aware HTTPS load balancer.
- Exactly two Cloud instances suffice for planned rolling upgrades; no temporary
  replica or extra machine is required if one node can carry the relevant load.
- Same HTTPS origin (including OAuth, MCP, WebSocket and install URLs); TLS
  verification and device pairing stay intact. Docker service DNS, not static IPs.
- Agent Linux/Windows and Cloud remain independently versioned. Frontend assets
  are independently versioned, served on the existing public origin.
- One-host two-instance mode addresses app deployment downtime, not host,
  PostgreSQL or NATS failure. Production host-fault tolerance requires redundant
  ingress, broker and database in addition to Cloud instances.

## Future multi-region deployment

The first release proves one-region rolling upgrades. Keep node identity separate
from public hostnames, region and device identity. Future regional ingress nodes
are selected by measured connectivity/latency, not by an assumed IP location;
each region can have its own local HAProxy and connection/data plane. Account
authority remains consistent globally, but a WAN-spanning synchronous database
or broker must not be assumed to deliver local-region latency. Prove latency,
regional isolation, cross-region authorization and recovery before enabling
multi-region routing. No new geographic deployment is required for v0.5.0.

## Database and node coordination

The preexisting PostgreSQL auth and relay connections hold exclusive lifetime
advisory locks. Auth token caches, in-process pairing/review state, runtime
family registry, call/result caches, usage reservations and transfer state cannot
be shared by blindly changing those locks.

Implementation order:
1. Establish PostgreSQL coordination primitives with per-boot node identity,
   expiring heartbeats, ready/draining phases, exact account/device routing,
   monotonically increasing fencing and atomic claim/renew/release.
2. Convert authorization to authoritative SQL transactional reads and writes,
   including refresh rotation, revocation, pairing and daily/monthly quotas.
   Use transactions, unique keys, CAS and verified idempotency, not a replica
   cache as authority. Short-lived invalidation notifications accelerate cleanup;
   missed notifications cannot permit revoked access.
3. Separate startup schema migrations (serialized advisory transaction lock)
   from ordinary serving connections, while preserving the standalone lock mode.
   Only enable cluster startup after the runtime invariants in this contract hold.
4. Use a shared cluster compatibility epoch with additive migration steps.
   Old and new runtimes must implement the overlapping protocol/schema before
   either serves requests during a rolling update.

Coordination records contain IDs, generations, phases and leases, never command
text, OAuth bearer tokens, file data or full results. PostgreSQL time provides
lease expiry. A node that misses its lease must not revive old ownership.
A stale owner must be rejected both before dispatch and when settling a result.
An unexpired device may be routed to a draining node for existing work, but a
draining node accepts no new connection claim.

## Request and transport routing

- Resolve the current exact device owner with account, device ID, node ID,
  generation and fence. Authenticate request and verify family/epoch at
  receiving and executing nodes; never accept an arbitrary node/tenant from
  a tool argument as authority.
- Send control envelopes over operator-authenticated NATS subjects scoped to
  the destination node. Core NATS has at-most-once delivery, so unknown outcomes
  are explicit and non-idempotent commands are not replayed. Durable events and
  settlement use a transactional idempotency key; JetStream redelivery cannot
  execute a command twice.
- Keep large results/file traffic on authenticated bounded streaming data paths;
  the broker is not a bulk file channel. Pin active streams to their owner,
  transfer only verified offset/size/hash state, and do not silently retry writes.
- Preserve per-account concurrency/usage admission across nodes; charge once
  per logical call and settle once. No stored command output by default.

## Planned rolling update: two nodes, no additional replica

1. Verify the peer is ready, compatible, and has enough resource capacity.
2. Mark the target node draining in PostgreSQL and remove it from new-connection
   balancing. Keep existing HTTP streams, WebSockets and native tasks reachable.
3. Finish active operations. Maintain live family heartbeats on the old node.
   For idle connections, request reconnect with existing pairing, establish
   the peer generation, confirm ownership handoff, then retire the old route.
4. If an active session cannot be transferred or safely drained, postpone this
   upgrade. An operator stop deadline must not be treated as permission to
   terminate work prematurely.
5. Atomically seal the local admission gate once every counted connection, call,
   session, transfer and process-owned flow guard has been released. Expiry of
   a database route is not proof of local completion.
6. Only after no remaining live task/transfer/session and verified reconnection,
   replace the drained instance with the new image; verify readiness, then
   re-admit new traffic. Repeat for the other node.

A running TCP/WebSocket connection cannot migrate transparently at the transport
layer. Agent must support reauthentication and session/result resumption keyed
to exact generations, or the orchestrator must retain the old node. Unexpected
node failure is distinct: interrupted/uncertain work may require user action,
never automatic replay of non-idempotent effects.

## Independent frontend

Retain Cloud and Agent repositories. The existing Vue source gets its own
immutable, content-hashed asset build and publication channel. Use same-origin
routing for API, MCP, OAuth, WebSocket and cookies. Public static resources can
be cached; account/session and OAuth responses cannot. Preserve embedded assets
for standalone deployments. Old and new frontend/backend versions need
adjacent API compatibility and rollback proof.

## Release gates

- Actual PostgreSQL multi-connection concurrent claim/release/expiry, generation
  fencing, tenant/revocation isolation, concurrent usage and token rotation.
- Two real Cloud instances and Linux/Windows Agent fixture exercises: route
  calls both directions; exact result once; cancel and revoke cross-node;
  reconnect after planned drain; running terminal and file transfer preservation.
- Force node loss, broker unavailability, stale lease and duplicate notification.
  Verify safe uncertainty, no unauthorized execution/settlement or replay.
- Measure single-node direct and cross-node calls, P50/P95/P99, memory and file
  throughput. Prove retained SQLite standalone and existing Agent compatibility.
- Test two-instance rolling upgrade, migration compatibility, rollback,
  immutable and independently deployed frontend; no new production deployment
  until these gates pass.
