# Independent connection plane — phase 1 candidate

Status: development candidate; opt-in; no Agent/protocol changes or production rollout.
Baseline: Cloud v0.6.1 (7fe37cafdda1d1703fe089af6cbaa523c6ffa43a).

## Decision

One public issuer/hostname, existing Cloudflare Tunnel and HAProxy. Keep the
Rust server, PostgreSQL and TLS-authenticated NATS; run the server independently
in two deployment roles instead of splitting the code into microservices.
Business blue/green workers and connection workers are distinct processes
with distinct cluster incarnation IDs, private TLS addresses, control sockets
and resource limits. An old Cloud is the default `unified` role.

```
     ChatGPT / Claude / Codex / browser                 Native Agent
                         |                                |
                         +--- same public HTTPS origin ---+
                                          |
                                Cloudflare Tunnel
                                          |
                                HAProxy TLS/HTTP ACL
                                   |              |
                      business active pool      connection pool
                      blue / green              conn-01 / conn-02
                      /mcp, auth, UI, API       /agent, transfer data
                                   |              |
                                   +-- private authenticated NATS/TLS ---+
                                   +-- shared PostgreSQL fenced state ----+
```

Unlike current HAProxy TCP passthrough, HTTPS paths cannot be matched until
TLS is terminated. Use the **same** HAProxy in HTTP mode (frontend cert
trusted by the Tunnel, validated backend TLS/SNI with the existing private CA).
Do not trust client-forwarded IP/role headers; keep current exact public Host,
request paths, headers and TLS/authorization rules. Internal transfer and
retained-result endpoints use the registered private peer TLS address, not
the public gateway. Block their public paths at HAProxy in split mode.
Never route `/agent` to business as a fallback. An unavailable connection
plane returns unavailable, not a silently misrouted duplicate handshake.

The sample is deliberately a template, not a production deploy script:
replace hostname/CA/cert/private backend addresses and validate in staging.
Front and backend timeouts must permit existing longest operations and
WebSocket heartbeats. Gateway certification and upgrades are independently
tested; phase 1 does **not** claim HAProxy process replacement preserves every
existing socket.

## Existing mechanism used, not rewritten

* `relay.rs::agent` authenticates the existing device bearer, verifies binding
  mode, and leases the device's exact route/generation. Business nodes do
  not accept this WSS endpoint. Connection nodes keep the same authenticated
  Relay implementation and NATS owner-forwarder. Agent pairing start/poll,
  authorization, status and updates remain on the business side; the
  registered WSS remains on the connection side.
* `cluster_issuer_http.rs` resolves OAuth/consent/pairing flow ownership and
  streams file data to the exact coordinator over private TLS. Public
  upload/download are routed to the connection pool; both roles retain
  authenticated private transfer and retained-result routes for mixed-mode
  coexistence. Existing direct file copy and cloud relay do not get a new
  transfer protocol, bucket or bearer. The capability, tenant, grant and
  generation checks still run at the owner.
* The exact NATS/PG owner route forwards execution and file transfer
  reservations to the existing device connection owner; old HTTP requests
  and retained-result forwarding use original authorization. No new
  request retry, duplicate execution or "success on timeout" policy.
* PostgreSQL is required for split roles. Standalone SQLite cannot coordinate
  independent processes, so refuses split startup; default unified works
  unchanged. Every process retains cluster startup/peer CA checks and
  authenticates NATS as before. This first candidate uses deployment roles,
  not separately versioned protocol implementations.

## Business publication (blue-green)

1. Start and validate green business processes with a **distinct** private
   address/port and control socket; leave connection pool unchanged. Both
   versions must use compatible PostgreSQL schema and NATS wire protocol.
   Confirm readiness, issuer/PKCE/session access, permissions, and multiple
   actual MCP calls on staging green. Do not rotate credentials while rolling.
2. Switch HAProxy business selection to green (disable blue only for new
   work; do not use maintenance mode or force-close sockets). Keep blue's
   peer TLS/NATS endpoints reachable. Validate green readiness continuously;
   rollback routing before stopping blue if green fails.
3. Confirm the owner-only `cluster-control status` reports `service_role=business` on both source and target; business role refuses native handoff. Invoke existing local cluster `begin` against a ready green **business**
   node. Old accepted HTTP responses drain; Hyper retires keep-alive.
   Existing native calls continue on connection owner; no Agent handoff on
   a business rollout. Keep old OAuth/consent flows reachable until consumed
   or their existing bounded expiry, as state remains route-owned. Retained
   results must migrate and verify exactly, not be dropped or recomputed.
4. Poll existing `finish` against exact target. Require sealed status,
   no accepted requests, no calls/sessions/transfers/flows or retained
   payloads, and ingress quiescence. Never kill a node based on elapsed
   seconds alone. Long work/old consent can delay retirement: that is
   intentional. Verify same native connection owner/epoch before, during,
   after; no pairing/reconnect and no duplicate terminal writes.
5. Stop only exact sealed blue process. Roll back by routing to retained
   compatible old deployment if still ready or creating a new incarnation
   and revalidating it. Do not reopen a sealed incarnation.
6. Migrate DB schema expand/contract: additive compatible columns/indexes,
   backfill, switch readers/writers after all required components support
   both versions, contract only once rollback window closes. A compatibility
   break affecting connection service requires an independently planned
   connection update, rather than pretending green business supports old
   data-plane nodes. Retain exact signed artifacts and restore procedure.

## Connection publication (later phase, not promised by this candidate)

Existing Agent is single-WebSocket; replacing its owner necessarily
reconnects. A staged connection rollout may drain native calls/sessions/
transfers with existing idle handoff mechanism, but cannot guarantee a
continuous socket on owner replacement. Choose same-role target, stop
selection of old connection worker, wait for idle ownership transfer, require
exact fence and check readiness; never direct handoff to a business worker.
A future independently versioned Agent enhancement could register an
authenticated standby connection, establish an epoch/fencing handshake,
promote only when target healthy, drain old accepted calls and verify
result identities before retiring old. Legacy clients keep old safe drain
behavior. Design/test that separately; do not ship Agent changes here.

## Failure semantics / release gate

* Unexpected owner crash, network failure, failed storage/NATS, and a
  node/host outage are not planned business updates; an active native
  process might continue while its result is uncertain. Return current
  exact status/uncertainty, never rerun a destructive command automatically.
* A single HK physical host remains one failure domain. Role separation is
  not host high availability. Separate hosts and redundant DB/NATS/gateway
  later, after profiling, are necessary for that distinct goal.
* No performance/zero downtime claim until exercised with actual current
  Linux/Windows Agents, real PG/NATS, exact TLS HAProxy split, long-running
  terminal, native direct copy, cloud-relay streaming and HTTP ranges,
  tenant/revocation fences, result polling, OAuth/pairing in progress,
  concurrent calls, same intent repeated only when idempotent, failover
  and rollback. Poll route identity/connection count/PID/pair bytes and
  marker exactly once. Correlate request P50/P95 and errors across update.
* Disallow planned release if route roles mismatch, a connection owner
  restarts, target readiness drops, pending calls/flows are destroyed,
  unexpected offline appears, or retained response/transfer bytes differ.
  Phase 1 project gate: at least unified regression, split native HTTPS
  smoke, active terminal across business drain/replacement, old and new
  data transfers round trip, zero duplicate command marker, no existing
  WSS migration. Further stress/version-skew/gateway/TLS/host tests
  remain release prerequisites.

## Configuration

Set `AIC_SERVICE_ROLE=business` on business Cloud; `connection` on stable
connection processes; omit or set `unified` to retain existing behavior.
All existing named HTTPS tenant cluster TLS/PG/NATS config remains required,
including control sockets and private proxy listener. Do not publish
private backend ports. Connection workers still load the issuer and
required authorities; independent startup is not a permission bypass.
No new public DNS name, no MCP or Agent address changes, no second public
proxy. Web bundle watching is business-only in split mode.
