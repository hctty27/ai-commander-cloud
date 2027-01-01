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

The intended Hong Kong topology is **two business nodes and two stable
connection nodes**. No second public entry is needed. The same service
role also supports one connection node for small installations or more
than two as socket capacity grows; all use unique private endpoints and
control sockets with shared PG/NATS.
Normal business traffic balances across ready business instances; during
a planned replacement only the verified survivor receives new work.
Least-connections distributes new sessions among healthy connection nodes;
each existing Agent remains bound to one node and one generation, not all
nodes. File streaming looks up its exact owner, regardless of ingress.
A failed single connection node cannot keep existing devices online; with
multiple nodes a reconnect can land on a healthy survivor, but this is not
lossless live handoff. Planned or unplanned connection-node replacement
differs from a business-only release.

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
* Browser shared-member status confirms only against the live exact physical
  owner/native consent and current member epoch; remote probe failure, old
  worker, revoked membership or route mismatch stays unknown. Per-view
  probes use bounded concurrency and a total deadline; unresolved rows stay
  unknown. MCP shared
  dispatch continues to use the existing exact OAuth family proof.
* Account summary, deferred call journal and support case reads use durable
  account/device state across business workers. Memory ownership remains per
  account/device and automatic probes remain on actual connection owners;
  monthly usage reservation/settlement remains shared in PostgreSQL. This
  branch is based on v0.6.1, not the concurrent membership/admin/abuse
  changes; retest their shared accounting and admission on the merged
  compatible Cloud before a real launch.
* Device lifecycle must not require a process-local startup cache. Browser
  rename/revoke and Agent status/self-logout resolve exact account/device
  identity in the durable store (including an exact revoked credential only
  for its own status/idempotent revocation receipt). Explicit disconnect
  forwards the original browser authorization to the exact live owner using
  an additive strict node-control NATS message; the owner rechecks current
  CSRF/session, route generation/fence and durable device authority before
  issuing the existing intentional-close signal. No disconnect replay or
  automatic retargeting; loss of a response is reported as uncertain.
  This internal message is additive; all split-role workers must support it
  before routing traffic to them. The external Agent and MCP protocols,
  subject ACL and PostgreSQL schema are unchanged.
* The exact NATS/PG owner route forwards execution and file transfer
  reservations to the existing device connection owner; old HTTP requests
  and retained-result forwarding use original authorization. No new
  request retry, duplicate execution or "success on timeout" policy.
* PostgreSQL is required for split roles. Standalone SQLite cannot coordinate
  independent processes, so refuses split startup; default unified works
  unchanged. Every process retains cluster startup/peer CA checks and
  authenticates NATS as before. This first candidate uses deployment roles,
  not separately versioned protocol implementations.

## First migration from unified deployment

The role default is unchanged. Upgrade existing unified nodes to the same
compatible verified binary first, without activating split routing, using the
existing planned drain procedure (older single-WebSocket Agents may reconnect
during that one-time owner migration). Add independent connection workers and
verify their role/health; keep the old unified worker reachable until its
existing native work and leases retire. Only once all participating nodes
understand the additive owner-control envelopes should the gateway permanently
split paths. Do not start a business role on an old device-owner process;
create a distinct incarnation. Preserve all PG schemas, canonical origin,
credentials and pairing receipts. No surprise production migration.

The current-binary unified compatibility test is not an assertion of live
interoperability with every obsolete signed release. The original signed-old
unified matrix remains a separate compatibility gate. First gateway TLS-mode
switch and connection ownership migration require a separately planned,
staged release; ordinary later business-only replacements do not.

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
The legacy native idle proof treats a completed child as inactive even if its
buffered terminal output was not yet read. Cloud therefore waits for a five
second terminal-activity quiet period before offering planned idle handoff;
active polling postpones that offer, but unused handles cannot indefinitely
block an otherwise idle migration. This is a bounded race mitigation, not a
promise that all delayed readers will see old-generation output. It never
replays a native command, manufactures a successful result, or changes Agent
protocol. Ordinary business replacement does not offer native handoff at all.
A future independently versioned Agent enhancement could register an
authenticated standby connection, establish an epoch/fencing handshake,
promote only when target healthy, drain old accepted calls and verify
result identities before retiring old. Legacy clients keep old safe drain
behavior. Design/test that separately; do not ship Agent changes here.

`cluster-control status.connections` remains the conservative count of active
connection guards, including handshakes, and is used when deciding whether the
old node can stop. `routable_connections` is the separate PostgreSQL count
of published ready, current routes on this live node; it is `null` if the
registry cannot be queried. Require the expected routable count on the target
before treating a reconnect as usable. It is not a substitute for the local
and durable drain gates or an actual end-to-end call.

## Stage 2 candidate: authenticated make-before-break for drained owners

This is a separate draft after the role split. Do not deploy it as an Agent
or Cloud release until the integrated candidate and real native matrix pass.
No new public endpoint, listener, infrastructure, or database schema is
introduced. The existing `/agent` endpoint and TLS origin are unchanged.

Roll out the compatible Cloud binary to **both** connection workers before
considering the new path available, and then upgrade the independently
versioned Agent. The first rollout itself necessarily uses the prior drain
behavior for legacy peers; do not advertise it as already invisible. In a
fleet with more than two connection workers the ready destination chosen by
HAProxy can be any eligible distinct connection worker, not an arbitrary
public endpoint. The operator's selected peer remains the required ready
survivor for seal verification; all actual target routes still prove a
strictly higher fence. Single-connection installations cannot preconnect a
separate target; add a second healthy worker before initiating handoff.


* New Windows/Linux Agent and a split **connection** worker negotiate an
  additive `x-aic-standby-handoff: 1` capability. Unified/old Cloud and old
  Agents use their existing v1 behavior; there is no unnegotiated frame.
* When the operator drains the source connection node and authorizes a peer,
  the old native idle request remains generation-bound. The upgraded Agent
  refuses it while any active terminal, retained process output, pageable
  search/cursor, active transfer, update, or pending shared work remains.
  A completed terminal is not necessarily safe to destroy. The existing
  native retention expiry is used (not shortened); a continuously used
  retained resource may intentionally postpone a planned connection update.
* Once safe, open a second authenticated WSS through the same HAProxy;
  the target checks the current owner account and exact draining source
  generation in PostgreSQL, requires distinct live nodes, reserves its local
  handshake slot, and returns `standby_ready_v1`. A standby socket has no
  runnable native grant, published route, or stored payload. Maximum one
  pending local handshake per device; preparation is bounded to three seconds
  client-side, five seconds server-side, and ordinary TLS validation remains.
  The target reserves a shared local preparation gate; an operator cannot
  begin its own planned drain while it is holding an already-prepared socket.
  Concurrent distinct standby handshakes can hold that gate together.
* If target preparation fails, the old Agent replies Busy and keeps its
  original WSS; it does not fall back to disconnecting a negotiated standby
  session. On success old sends its exact IdleClosed proof and old lease is
  released. Reuse the already open target socket without reconnect backoff for
  the existing full-runtime handshake. Target may claim only the same
  source-generation/fence recorded in the planned drain, only after its lease
  has expired/released, using the original increasing-fence CAS. A stale,
  foreign, cancelled, current-live or already-replaced source cannot be
  overwritten. Target publishes only after ReadyAck and family readiness.
* While an upgraded connection is draining, already-authorized requests may
  continue against its exact live connection guard; no unrelated connection
  admission is opened. The handoff gate serializes new call/transfer admission
  with the final idle proof. Personal ingress may briefly wait for a durable
  planned route transition before dispatch; the exact existing forwarding
  recovery can retarget only an unadmitted logical request, never replay work
  with an uncertain or admitted outcome. File/shared requests retain normal
  exact authorization and data-plane fencing; do not infer every possible
  concurrent request is yet invisible through the short promotion gap.
* Local operator `standby_prepared` and `standby_promoted` counters distinguish
  actual second-socket proof from successful publication. The operator still
  seals only after all active guards, pending handoffs, retained results and
  transfers are resolved. Run the independent native fixture with real
  terminal and transfer status leases: verify the old status is still usable
  even after the device route changes, then require its natural expiry and
  actual connection-worker seal/replacement without shortening that lease.
  The existing 10-minute terminal transfer-status lease can therefore delay
  a connection-worker replacement; normal business releases do not wait for it.
  If a resource is still retained, abort the drain
  and preserve the old WSS rather than forcing an upgrade.
  A committed release is distinct from an idle refusal: cancellation waits
  through the short promotion window or target's pending lease expiry so it
  cannot invalidate an already prepared candidate mid-commit. If the target
  never completes, the bounded expiry allows ordinary reconnect recovery.

This is **safe deferred handoff**, not migration of a running native family.
A process may still be running during the drain, and its output/transfer is
kept on the old connection rather than moved. This candidate cannot guarantee
zero delay, completion of a connection update while a long-lived session is
in use, or no loss after an unplanned crash. A future capability can transfer
an authoritative source lease snapshot to the new owner (same device/OAuth
family, exact sequence/nonce, bounded existing expiry and fresh authorization)
then use native `RuntimeFamilies::resume_batch` to rebind its existing local
kernel. Do not accept target authority from an Agent-provided offer alone;
shared family and live file transfer ownership have separate constraints.
Do not weaken the current safety gate until those independent continuation
proofs are implemented and fault-tested.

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
  smoke (one and optional two connection-role nodes), active terminal across business drain/replacement, old and new
  data transfers round trip, owner rename/disconnect/revoke and bearer status/self-logout across business workers, zero duplicate command marker, no existing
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

## Minimal shared Compose configuration

Use the existing deployment workflow, not a separate config center. The
examples in this directory are **staging-only**, never live settings:

* [compose-split.example.yml](compose-split.example.yml) describes two
  business instances and two connection instances using the same anchor.
  This is the intended HK topology; the one-connection variant is optional.
  Service/DNS names and role are the only distinguishing runtime settings;
  each container can keep private port 8765 because its address is unique.
  The durable runtime node UUID is generated anew on each process start;
  do not share an incarnation ID manually.
* [shared.example.env](shared.example.env) shows the shared configuration
  structure. Copy privately to local `shared.env` and keep actual existing
  OIDC/account/DB/NATS/domain secrets and settings identical across roles.
  Do not check this file, secret material or the cert/key directory into Git.
  Mount the current verified certs read-only; private key ownership/mode
  must remain compatible with the official non-root UID 65532.
* [deployment.example.env](deployment.example.env) shows private operator
  image references and the existing network. Pin verified digests; blue
  and green may use differing compatible images during release, while
  the connection image remains unchanged. These are deployment inputs,
  not another runtime configuration service.
* [haproxy-split.example.cfg](haproxy-split.example.cfg) is for the single
  existing HAProxy on the same private network. It uses Docker DNS for
  backend addresses (no fixed IP). Keep backend and broker ports unexposed.
  Canonical Host and TLS verification stay unchanged. The tunnel's
  existing HTTPS service should target this gateway with the new frontend
  certificate chain verifiably trusted; never disable origin verification.

The per-container Unix control socket lives on its own owner-private tmpfs,
even though the shared file configures the same path. No separate database,
NATS broker, public hostname, configuration center or credentials per node.

The four-service HK template is the default. Example commands for a
**disposable staging project**, after all local config/certs and external
network have been prepared (do not run them against the current production
Compose project):

```sh
docker compose --env-file deployment.env -f compose-split.example.yml config --quiet
docker compose --env-file deployment.env -f compose-split.example.yml \
  up -d business-blue business-green connection-01 connection-02
```

To use the small one-connection
variant in a disposable staged environment, select
`business-blue business-green connection-01` only in Compose, and leave
conn02 out of HAProxy. This is a deployment choice, not a code fork.
Adding a healthy second connection worker later means creating only that
service with the same shared config and enabling its HAProxy backend entry.
Validate readiness before allowing selection.
Existing connections do not automatically rebalance and need not reconnect.
