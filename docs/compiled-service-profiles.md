# Compiled Cloud service profiles (phase 1, verification only)

Baseline: Cloud v0.7.4 commit `b936a3c3d4b33ffe98ec551c5c9d7212cf5f7983`.

## Topologies and build boundary

| Mode | Executable(s) | State |
| --- | --- | --- |
| Standalone unified | existing `server` | SQLite or PostgreSQL, no NATS required |
| Lightweight split | `cloud-business` + `cloud-connection` | shared PostgreSQL and authenticated NATS |
| Cluster split | 2+ business and 2+ connection processes | same shared PostgreSQL and authenticated NATS |

The existing unified binary continues to support existing runtime roles for
compatible deployment and rollback. Dedicated artifacts use mutually exclusive
Cargo profiles. Build separately (never use an all-features build):

```sh
cargo build --locked --release --bin server
cargo build --locked --release --no-default-features --features business-profile --bin cloud-business
cargo build --locked --release --no-default-features --features connection-profile --bin cloud-connection
```

The dedicated targets reject non-cluster startup, incompatible explicit
`AIC_SERVICE_ROLE`, and standalone migration/preview entrypoints. They use the
same existing private HTTPS listener, public origin, HAProxy routing, node
operator control, PostgreSQL and NATS configuration. There is no new public
listener or Agent update requirement.

## Why the shared core must stay

- NamedServer constructs tenant migration markers and matching combined
  issuer/resource/relay configuration before serving. Both roles need the
  same durable user/device identity, grant family and revocation state.
- The public ingress is role-restricted, but cluster owner forwarding uses
  the unfiltered authenticated local router. The exact bounded forwarding
  allowlist includes signin/authorize/token and pairing verify/approve/poll.
  Removing the issuer or pairing routes from the connection target without
  first changing ownership semantics would break existing flows.
- Native device generations, registry leases and fences are used across
  dispatch and retention. A business process must be able to dispatch and
  authorize work on the connection owner; the connection process must
  independently recheck current authorization, not trust the caller.
- File-transfer upload/download and retained-result peer handlers must remain
  available on both roles through the pinned private TLS topology. The
  existing capability, grant-family, owner and receipt checks remain intact.
- The release channel and signed Agent update validation remain shared.
  Frontend asset hot-watch is not needed by the connection target.

The first compile boundary intentionally removes the connection target's
embedded dashboard/marketing asset module and public MCP transport. The
business target does not compile the direct Agent WebSocket ingress handler.
The dependency graph still includes the shared security/dispatch core; no claim
is made that all OAuth or MCP model types are absent. This is not a new
protocol, trust model, or an authorization change.

## Verification contract

The independent proof workflow builds the exact baseline and three candidate
release executables with the same compiler, reports raw/compressed binary
bytes and ELF dynamic dependencies, checks embedded frontend and direct Agent
handshake markers, validates role mismatch rejection, and uses actual existing
TLS/NATS/HAProxy/PostgreSQL/native split fixtures against separately compiled
targets. The test compares startup RSS snapshots only, not loaded steady-state
memory or latency. A single-connection-worker matrix includes one surviving
business node during business replacement; it is not an independent dedicated
1+1 deployment conformance certificate. The old unified binary remains in
the mixed-role compatibility fixture.

## Independent release and migration (not enabled by this PR)

No formal release workflow, version catalog, signing key, image or production
deployment changes are part of phase 1. Independent business and connection
release streams require separate signed artifacts/digests and explicit
compatibility metadata covering supported shared schema, protocol epoch,
registry/forwarding envelope and Agent protocol versions. Keep old artifacts
and DB backups; retain the current unified fallback; never infer compatibility
from version strings or weaken fences to make a rollback work.

After passing the new proof and existing release gates, deploy compatible
connection workers first in an isolated mixed-role test, then route through
the existing gateway. Routine business-only updates must retain the exact
connection worker digests and starts; test active resource continuity during
upgrade and rollback. Updating a connection worker is a separate maintenance
operation using existing supported handoff/drain semantics. Incompatible
shared schema/wire changes advance the compatibility epoch and need a coordinated
upgrade rather than silently mixing binaries. This PR alone does not publish,
deploy or certify those independent release streams.
