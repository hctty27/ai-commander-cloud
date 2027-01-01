# Cloud abuse protection

The same protection applies to free and Pro accounts. This is not a device,
space, file-size, transfer-volume or monthly Pro quota. Agent/transport wire
formats are unchanged.

## Admission

- Existing mail, login mailbox/global limits and memory-aware password hashing
  remain in force. New coarse per-node request buckets protect expensive public
  route groups *before* authentication and payload parsing. They never trust
  caller-supplied forwarding/IP headers. Signed peer transfer traffic and health
  requests bypass this public perimeter; long-running accepted work is not timed
  out. The MCP authentication phase additionally uses a bounded 64-permit guard
  which is dropped before dispatch.
- A new authenticated MCP tool operation is admitted once at its ingress.
  An atomic GCRA decision is shared by all ingress nodes via the existing
  PostgreSQL relay database (SQLite for standalone). One durable row per account,
  one statement per ordinary new operation. A denied request creates a
  node-local one-second cooldown, bounded to 4096 entries; repeated denials in
  that interval do not hit the admission table. No state keyed by unknown
  bearer values.
- Initial, **provisional** configuration: 32 new requests per second, burst 128.
  Overrides `AIC_ABUSE_CALLS_PER_SECOND` (1..1000) and
  `AIC_ABUSE_CALL_BURST` (1..10000) must match across nodes. Rate is independent
  of monthly usage. Tune with disposable two-node benchmarks and measured load
  before production reliance. Per-node public request rate/burst defaults:
  MCP 512/1024; identity/password/mail/OIDC 64/128; Agent pairing/review 128/256;
  external file transfer HTTP 256/512; OAuth consent/token/introspection
  512/1024; authenticated user console 256/512; unauthenticated DCR 128/256.
  Keeping cheap OAuth/DCR separate from expensive login prevents legitimate
  bulk client registration and grant rotation from consuming KDF capacity. These are workload admission rates,
  not configured device-count caps. Existing live connections stay intact.
- The new-work gate is **not** applied to device listing, usage, existing
  asynchronous results, transfer status/cancel or active process/search/file
  cursor continuations. Deleting/ending existing work retains existing authority
  checks. All public HTTP remains subject to capacity protection.
- Temporary refusal returns an MCP structured code
  `account_temporarily_throttled` plus `retry_after_seconds: 1`; operator
  pause returns `account_work_suspended` (no automatic permanent ban).
  Fail-closed storage refusal returns `admission_unavailable`.
  Public perimeter overload returns HTTP 429 with Retry-After. No denied
  invocation enters monthly reserve/settle or Agent dispatch.
- Existing durable call-ID/forward fencing, settlement idempotency, fair queues,
  actual memory and scratch disk reservations, and paced file relay stages
  remain responsible for work, concurrency, uncertain execution, and streaming.
  A repeated independently submitted command is not inferred to be a retry:
  deduplication relies on exact existing operation identity, not command content.

## Operator and privacy

Operator summary/mutation uses the relay DB connection within its audit
transaction. Pausing does not disable login or destroy results or active tasks.
Resuming clears admission debt; up to one second of local deny cooldown may
remain. The summary exposes account-level admitted and throttled cumulative
metadata, no tools, paths, arguments or contents. Locally coalesced denials are
folded into the next durable decision; an evicted/restarted cache can lose
recent coalesced counts, so these are operational telemetry, not billing.
No independent storage service or unbounded per-request history.

Existing local cluster-control status adds `relay_payload_bytes_in`,
`relay_payload_bytes_out`, and `ingress_throttled`. They are per-process,
saturating counters, reset on restart; count handled data legs (native and
HTTP, including external attachment downloads and cluster peer streams), not quoted billing traffic. A direct
peer-to-peer copy does not add relay payload bytes; fallback counts only its
relay leg. Actual memory/disk checks and transfer streaming remain unchanged.

## Validation

Tests include exact burst/refill/pause tests, separate-account isolation,
PostgreSQL two independent connection concurrency, and a dedicated disposable
two-real-HTTPS-node/TLS-NATS fixture with low synthetic thresholds. Existing
native/cluster tests continue unchanged. No production flood tests.

Initial local isolated Python/SQLite WAL FULL probe of the exact SQL:
two independently connected workers at the same synthetic timestamp admitted
128 of 260 calls in total (not per connection). Query P50/P95 0.035/0.149 ms.
500 paced standalone queries: P50/P95 0.010/0.017 ms. This does not include
Rust runtime, OAuth, PostgreSQL transport, or actual production hardware.

During a rolling upgrade only upgraded ingress nodes enforce the new policy;
finish updating all ingress nodes before announcing cluster-wide enforcement.
Existing work admitted before the operator pause is allowed to complete.
