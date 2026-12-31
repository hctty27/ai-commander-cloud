# Single-region Cloud cluster and rolling replacement

Cloud remains single instance by default. SQLite and standalone PostgreSQL
installations do not need NATS or a gateway. Two Cloud nodes behind one HTTPS
gateway are sufficient for planned replacements, provided either node can
carry the workload. This does not make a single host, database, broker or
gateway highly available.

## Prepare

1. Keep the existing canonical HTTPS origin, Google OAuth identity, signing
   configuration, account/session keys, and dedicated PostgreSQL database/role
   identical on both nodes. Stop the old **standalone** Cloud before the first
   shared-cluster startup; the PostgreSQL exclusive locks deliberately prevent
   a mixed standalone/cluster serving configuration. This one-time transition
   is not a rolling update. Verify database recovery before migrating.
2. Run a dedicated authenticated NATS Core account on the private network.
   Enable TLS with a certificate matching the configured NATS hostname and
   authorize only these publish/subscribe subjects for Cloud nodes:
   `aic.cluster.v1.node.*`, `aic.cluster.v1.call.*`,
   `aic.cluster.v1.http.*`, and `_INBOX.>`. Allow the 4 MiB control-envelope
   bound. NATS does not store or forward bulk files. Do not expose the broker,
   database or node ports publicly.
3. Give each Cloud node the normal named HTTPS production configuration with
   its own private Docker **service DNS name** and TLS certificate valid for
   the same canonical public issuer hostname. The backend listens on its own
   assigned RFC1918 address. Use the existing automatic private-proxy
   selection (`0.0.0.0:8765` selects exactly one private IPv4; it does not
   bind a wildcard address). No fixed host/container IP is required.
4. Both nodes must have a private, distinct, writable control directory
   owned by the dedicated Cloud service UID. Prefer a per-container tmpfs
   (UID/GID 65532, mode 0700 for the official image), recreated empty for each
   replacement container. The owner-only Unix socket is never exposed over
   HTTP. If a supervisor instead keeps a persistent host control directory,
   use a fresh owner-private socket pathname for every process incarnation.
   Startup deliberately refuses any existing pathname; it will not remove a
   socket that might belong to a live process. Reusing a static persistent
   path requires the operator to verify that the exact previous process is
   stopped and the path is its stale socket before separately removing it.

Add only these settings to existing **named HTTPS tenant PostgreSQL**
configuration on each node. Substitute your own endpoints and mounted CA files;
use secrets management for the NATS credentials.

```dotenv
AIC_CLUSTER_MODE=1
AIC_NAMED_PRIVATE_PROXY=1
AIC_CLUSTER_NATS_ENDPOINT=tls://nats:4222
AIC_CLUSTER_NATS_USER=<dedicated-cloud-user>
AIC_CLUSTER_NATS_PASSWORD=<dedicated-cloud-secret>
AIC_CLUSTER_NATS_CA=/certs/nats-ca.pem
AIC_CLUSTER_PEER_CA=/certs/cloud-peer-ca.pem
AIC_CLUSTER_CONTROL_SOCKET=/run/aic-cluster/control.sock
```

`AIC_CLUSTER_PEER_CA` verifies the private Cloud-to-Cloud HTTPS transport
against the canonical issuer hostname. It does not modify Google OIDC or
client TLS trust. `AIC_TLS_CERT` / `AIC_TLS_KEY` remain the actual HTTPS
certificate/key. The same broker and database must be used by both nodes.
The second node refuses to join if the broker cannot authenticate the already
ready peers, their registered HTTPS endpoint fails canonical TLS readiness, or if the database contains a still-live incompatible cluster
protocol epoch. There is no fallback to insecure broker traffic or automatic
downgrade. If an existing ready peer has failed, wait for its authoritative
lease to expire before retrying startup; do not manually delete its rows.

## Gateway

Keep the existing public DNS and Cloudflare Tunnel; point the tunnel's HTTPS
origin service to the gateway, with origin TLS verification and SNI set to
the canonical issuer hostname. Use TCP passthrough to node TLS, dynamic
Docker DNS, and readiness health checks over TLS. Example HAProxy configuration
(`commander.example.com` is a placeholder for the existing public hostname):

```haproxy
global
    stats socket /run/haproxy/admin.sock mode 600 level admin
defaults
    mode tcp
    timeout connect 5s
    timeout client 1h
    timeout server 1h
    timeout tunnel 24h
resolvers docker
    nameserver dns 127.0.0.11:53
    hold valid 10s
frontend entrance
    bind :8765
    default_backend cloud
backend cloud
    balance roundrobin
    option httpchk
    http-check send meth GET uri /health/ready ver HTTP/1.1 hdr Host commander.example.com
    http-check expect status 200
    server cloud01 ai-commander-01:8765 check check-ssl check-sni commander.example.com verify required verifyhost commander.example.com ca-file /certs/cloud-peer-ca.pem resolvers docker init-addr last,libc,none inter 1s
    server cloud02 ai-commander-02:8765 check check-ssl check-sni commander.example.com verify required verifyhost commander.example.com ca-file /certs/cloud-peer-ca.pem resolvers docker init-addr last,libc,none inter 1s
```

Keep the admin socket private to the gateway operator. Do not configure
a health or drain action that forcibly closes existing TCP sessions. Confirm
both backend health checks and an authenticated device list before routing
new public work. The example assumes Docker's embedded DNS on a user-defined
network; another orchestrator should use its own DNS resolver.

## Rolling update

The `server cluster-control` CLI uses the existing local socket and the same
service UID (the official container already uses it). For example:

```sh
docker exec ai-commander-01 /server cluster-control status
docker exec ai-commander-02 /server cluster-control status
```

Each returns its current unique process-incarnation `node` UUID and counts of
connections, calls, sessions, transfers, flows and retained payloads. Use
the ready second node's **actual current UUID** as `PEER_UUID`, not a service
name and not a UUID copied before its last restart.

1. Verify both versions use the same cluster protocol epoch, peer readiness and capacity.
   Mark gateway backend `cloud/cloud01` as `drain` via its owner-only HAProxy
   admin socket **before** beginning origin drain, so reconnecting clients land
   on the ready peer. Do not use `shutdown sessions server` or a forced health
   transition that kills existing connections. Then run
   `docker exec ai-commander-01 /server cluster-control begin PEER_UUID`.
   Verify that new connections go to the ready peer. A TCP drain alone does not
   migrate existing HTTPS connections: a newer Cloud incarnation retires idle
   HTTP/1 keep-alive and HTTP/2 connections with protocol graceful shutdown
   (GOAWAY), preserves already accepted requests and response bodies, and keeps
   the private TLS listener reachable for authenticated peer data until sealing.
   WebSocket/native sessions are separately guarded and are not forcibly closed.
2. Run `docker exec ai-commander-01 /server cluster-control handoff PEER_UUID`.
   Eligible idle new Agents reconnect with their existing pairings; busy
   native processes, sessions, transfers, local authorization prompts and
   retained results must finish. Old Agents may require a normal manual
   disconnect/reconnect after their work completes; do not force-stop them.
3. Check status and run `docker exec ai-commander-01 /server cluster-control finish PEER_UUID`.
   Only an explicit successful finish with `phase: sealed`, zero remaining work,
   `ingress_connections: 0` and `ingress_quiescent: true` (newer nodes) permits an
   operator to stop and replace that container. `ingress_retiring: true` means
   old HTTP connections are retiring; it does not imply every body/stream has
   finished. The sealed origin stops accepting transport connections and waits
   for already accepted work to complete. A refusal after runtime sealing can
   mean an existing response is still streaming: poll status and finish again;
   do not stop the process or attempt cancellation after sealing. The CLI itself
   never stops a node or Agent. A refused or uncertain operation is not
   permission to stop it. Check status, or use `cancel PEER_UUID` before
   sealing and restore gateway readiness if the planned update must wait.
4. Replace only the sealed container with the verified new image, retaining
   the same database, secrets, public origin, service DNS name and network.
   Recheck TLS/readiness/current node UUID; restore the gateway backend to
   `ready`. Repeat for the other node using the new UUID.

Mixed-version first rollout: a historical Cloud binary that has no
`ingress_retiring` / `ingress_quiescent` fields does not implement origin-side
connection retirement. During that node's first upgrade, drain HAProxy first,
avoid beginning new work on an existing pinned connection, allow clients to
reconnect normally, and use that binary's documented stop conditions. A stale
HTTP/2 tunnel can stay pinned to an old origin until the transport reconnects;
no new binary can retroactively make an old origin send GOAWAY. Do not describe
this first mixed-version transition as interruption-free. Once both nodes run
the new implementation, future planned rolls retire old connections at origin.

Do not roll incompatible protocol epochs together. For an unexpectedly
interrupted node, the system fences expired generations and reports uncertain
non-idempotent outcomes rather than replaying commands or inventing results.
A planned rolling update does not guarantee the survival of a crash, a
network partition, or a forced container stop. An ordinary new tool request
that has not passed authenticated admission may receive a documented no-effect
refusal while a device is handing off; distinguish this from an unknown result
of an admitted call. Never automatically repeat an operation with an uncertain
outcome. Long-lived streams and native handles can postpone a planned seal;
there is no arbitrary forced deadline for accepted work.

## Distribution and frontend

Agent component publication and Cloud activation remain independent.
A signed Web release can be switched and rolled back separately without
restarting either node; distribute the same verified immutable web asset
bundle and active pointer to both nodes. Do not run an unsynchronized
schema/identity change across nodes. Verify the exact release and current
cluster state before a real deployment.

### Retained call results during planned replacement

After **all** live Cloud nodes advertise retained-result handoff support, the
operator's `finish` command attempts a bounded transfer of terminal *owned*
call results to the exact ready peer before checking for a seal. Results remain
in budgeted memory or existing unlinked scratch storage. PostgreSQL contains
only owner, ticket digest, payload checksum/size and remaining idle expiry; the
original execution dispatch and call ID never change. The direct peer HTTPS
stream uses the registered private endpoint and a scoped one-time ticket.
Only a committed destination and a matching acknowledgement allow the source to
release its copy. A transport or checksum failure keeps the source until retry
or idle expiry; a confirmed lost destination lease permits exact source recovery.
Reads by another family/account or after device/family revocation remain denied.

No shared native runtime result is rebound to a new device generation.
Delegated results keep their original generation/consent fence; their generation
must drain and the existing result lease expire before planned native handoff.
Active terminal handles, file transfers, and retained file-transfer statuses
continue to follow the existing drain gates and may require waiting. Mixed
old/new Cloud nodes fall back to the previous result-expiry wait; no result is
forced out early.
