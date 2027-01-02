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

## Independent signed release candidate and migration

The independent workflow candidate uses `release.business.version` and
`release.connection.version`; each initial value is v0.7.4 and is advanced only
when that component needs a release. The existing `release.version`,
`cloud-v*` tags, unified archive and unified release workflow are unchanged.

| Component | Independent tag namespace | Container repository |
| --- | --- | --- |
| Business | `business-v*` | `ghcr.io/<owner>/ai-commander-business` |
| Connection | `connection-v*` | `ghcr.io/<owner>/ai-commander-connection` |

A formal tag selects exactly one version and static musl build. The existing
Cloud CI and compatibility suites plus the independent compiled profile proof
must succeed. The split tag pipeline uses the same Cloud publisher public key
(distinct from the Agent publisher), with its own signature domain, source
commit/tree, protocol git pin, cluster protocol epoch, role, version, component
sequence, exact package member hashes and immutable role-specific OCI digest.
A release only pushes the selected role's image; it never publishes the other
role's package, rebuilds its image, changes its tag or deploys either service.
The shared legacy Agent channel remains byte-pinned in both images.

PR rehearsals use disposable Ed25519 keys and private localhost registry only;
no production key, GHCR push, tag or deployment. Rehearsal manifests always
have `published:false`. Verification rejects role substitution, modified
signatures and rehearsal/public substitution. An isolated synthetic signed
counterpart envelope tests the future external-verification path; it is not
published or included in deliverable artifacts.

Future formal tags run the exact v0.7.4 unified baseline probe and the compiled
1-/2-worker matrices. When an independent counterpart is already officially
released, the proof downloads its highest stable version, verifies its exact
Cloud signature, published identity, immutable image, protocol revision and
compatibility epoch, and uses its exact signed executable in the candidate
matrix. A mismatching revision/epoch requires a coordinated migration; no
silent mixing. Formal release workflows are serialized across both streams.

Keep old artifacts and DB backups; retain the unified fallback; never infer
compatibility from version strings or weaken fences to make rollback work.

After passing the new proof and existing release gates, deploy compatible
connection workers first in an isolated mixed-role test, then route through
the existing gateway. Routine business-only updates must retain the exact
connection worker digests and starts; test active resource continuity during
upgrade and rollback. Updating a connection worker is a separate maintenance
operation using existing supported handoff/drain semantics. Incompatible
shared schema/wire changes advance the compatibility epoch and need a coordinated
upgrade rather than silently mixing binaries. This PR contains the independent build/sign/publish workflow candidate, but does
not create any official tag, publish, deploy or activate either stream. The
first official releases and future mixed-version compatibility need recorded
evidence before production rollout.
