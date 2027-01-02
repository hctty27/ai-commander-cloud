# Shared-space device scope: reviewed implementation plan (draft; not runtime change)

Baseline: Cloud v0.7.5, main fa870adb709c443ce2dd0dccdd42b587660b0044. Native protocol pinned in Cloud Cargo.toml to Agent c8a7a4ee5f940dc9c7a7602e0cf56131586b6882.

## Product contract

* One active owned space per account, membership in multiple other spaces. Owner may rename or delete their own space. No ownership transfer or re-sharing.
* Owner first establishes a space device pool from their existing private device directory tree. The tree is metadata, not authority. An individual device or a directory snapshot selects current devices. An explicitly labelled dynamic directory tracks descendants, including future child directories; a per-device exclusion overrides dynamic inclusion.
* Member invitation continues through the verified email and single-use existing token flow. Until identity verification **and** explicit scope selection, a member sees no devices. Per-member selection can only narrow the owner's pool. Pending or unconfirmed local authorization is never an executable grant.
* Members see only effective devices and the necessary ancestor directories, never unrelated directory names, sibling counts, owner-private metadata, inactive rules or foreign devices. Use stable IDs internally, not editable names. A moved directory retains identity; a deleted directory removes its dynamic rule (never matches a reused name). A snapshot stores device IDs and is unaffected by directory rename or movement. Exclusion wins over every include. Removal from pool overrides every member rule. A newly eligible device is pending until the existing native consent workflow confirms its exact receipt.
* New/old UI: do not display inactive scope controls as operational. Preserve older flat API semantics while feature disabled. After activation, do not accept stale clients silently issuing unrestricted grants.

## Audit of current runtime contracts

`src/shared_spaces.rs::member_device_access` currently joins the live whole-space member, unwithdrawn device request and exact native receipt. It has no member-by-device permission. PostgreSQL uses an explicit lock order across membership/space, request and receipt rows; SQLite serializes with the existing issuer/auth-store transaction.

All of the following depend on this authoritative selection, plus their own additional guards:

* shared_runtime.rs: local candidate selection, with_current_shared, enqueue, wire admission, lease renewals, result publication; current native device owner, receipt, stamp and route.
* shared_cluster.rs: owner-node dispatch and exact result recovery; cluster_device_control.rs: physical status probe and revalidation.
* shared_call_results.rs: immediate/deferred result fences, exact OAuth client/family.
* file_transfer.rs and file_transfer_auth.rs: copy endpoints, raw HTTPS upload/download, provider imports, transfer continuations. shared_spaces.rs::cluster_shared_http_current checks exact selector, route generation/fence and registry before bytes are released.
* device_memory_http.rs: existing member-private memory scope.
* shared_device_http.rs: member listing and exact native connection observation.
* Existing runtime audit records exact actor, share epoch, member epoch, lease, call, OAuth family and client digest; preserve it.

No change to authenticated ownership, device pairing, signed local consent, account-wide device access grant, OAuth identity or existing runtime-family/transfer gates is permitted.

### Why a device allow-list alone is insufficient

Existing member_epoch identifies the whole space membership. Native Agent `src/shared_space_local.rs` keys closed member epochs by (space_id, share_epoch, actor_account_id, member_epoch). Its open and transfer gate refuses this exact tuple after revocation. The Agent family scope comparison also includes exact consent, native stamp and epoch. The original Cloud member removal enqueues native revocations for **every** active device share; deleting a single membership row is not selective.

A bool allow-list would either revive old leases/results on re-grant or cause a legitimate re-grant to be blocked by a durable native tombstone. Neither is acceptable.

### Minimal protocol-compatible authority design, requiring independent security review before wiring

Use fresh per-(space, member, device, share receipt) **access instance epoch** for the existing wire member_epoch field. Preserve the independent membership epoch as a separate parent authority check. No Agent or wire schema change is proposed. Native c8a7a4e accepts and fences the exact epoch tuple independently per device/share; current transfers and result registry already bind that tuple.

* Authority row must bind space, exact verified member identity, live membership epoch, original owner/device ID, current share_epoch, native receipt ID/digest and fresh instance epoch. Re-grant never reuses an epoch. Scope rules are intent only. Pending, withdrawn or unconfirmed local receipt cannot become an authority row.
* Runtime lookup must intersect the live membership, active exact receipt, current owner pool, explicit member scope and current access instance. Fail closed on any absent/mismatching values. Do not trust client-supplied group paths, owner IDs, epochs or device labels.
* Revoking one instance durably records the exact native member tombstone and denies new enqueue/results/bytes immediately in the same authority transaction. Keep unaffected devices and members active. Re-grant uses a new epoch; old concurrent jobs and transfer handles must remain invalid forever. Device withdrawal revokes all instances on that share; member leave/removal revokes all instances for that membership; deleting the space invokes the existing deletion/audit/outbox flow.
* Review all consumers of member_epoch including existing revoke outbox ACK identity, family equality, transfer selectors, cluster registry, audit, privacy memory, asynchronous result cache, retries and local withdrawal. No overloaded field may be assumed to remain the parent membership epoch. Existing tests and authorization boundaries remain mandatory.

### Dynamic rules and cross-store races

A dynamic rule is not a wildcard capability. Materialize only exact eligible device instances with existing consent. Every owner group create/move/delete/assign or device ownership change that changes dynamic eligibility must be fenced before the directory change becomes visible to runtime. Snapshot selection uses a revision checked at submission and materialized device IDs; stale client sends fail rather than broadening.

PostgreSQL: keep authoritative directory and scope changes in one transaction where possible, with documented global lock order and serialization retry only before external work. Revocation and access-instance epoch update must commit together, with durable native outbox entries. Audit contention with route heartbeat, member removal, device/local withdrawal and transfer commit.

SQLite: existing relay and auth stores are separate databases, so two sequential commits are not atomic. Use a durable scope revision/frozen barrier in the authority store before editing any directory state that influences dynamic rules; freeze prevents new admissions and results for affected scopes until exact reconciliation commits, including recovery after crash. Never freeze unrelated owner personal operations. No optimistic expansion or automatic replay. Require regression for crashes before/after every commit and stale reconciliation. If this cannot be demonstrated, leave dynamic scope disabled.

### Rolling compatibility and migration

Feature flag initially off, expand-only tables. Introduce explicit all-node scope capability and durable activation marker; after the marker commits, refuse registration/renewal of nodes that do not enforce scoped admission. Follow existing deletion guard approach under the node registration/capability lock. Both business and connection nodes must support it; do not roll back an incompatible binary after scoped policies activate. Legacy API remains exactly unchanged until activation, and stale clients cannot create implicit full-scope membership afterwards.

One-owned-space invariant needs transactional uniqueness for active ownership (separate active owner registry, or equivalent DB constraint); do not delete existing rows blindly. User approved cleaning legacy spaces only at a future separately reviewed deployment. Use existing soft-delete per-space owner path with durable native revoke/ACK, tombstone, invitation revocation, membership cleanup, and preserve security/audit history. Never unpair or delete original personal devices. Confirm no live legacy grants remain, then populate active-owner slots and activate after mixed-node gate. Dry-run reports counts only, no credentials. This draft performs no live migration.

## Required tests before activation or merge as an executable feature

Real SQLite + PostgreSQL (both migration and concurrent scope/group changes), native Linux and Windows Agent using pinned protocol, both roles and two business/two connection nodes, including mixed-version startup. Verify invitations, same-email distinct accounts, foreign UUIDs, no hidden ancestor/sibling leakage, single-owned-space concurrent creates, nested rule/snapshot/exclusion precedence, directory moves/deletions, pool removal, explicit pending success after native grant, offline local withdrawal, partial failures and strict fail-closed behavior.

Admit a long command and a file/transfer continuation then selectively revoke: no new jobs, old output/bytes/commit after fence, exact native ACK, unaffected peer retains access. Re-grant with new instance and prove old handles stay dead. Test logout/OAuth revocation, agent reconnect, HAProxy/connection node handoff, retry idempotency and stale request versions. Include shared memory isolation.

Desktop/mobile Chromium and WebKit real UI tests: pool checkbox/tree/search, snapshot vs dynamic, pending status, member limited view and exclusions; assert selection preview and actual server-authorized list agree. Do not label prototype clicks as grants.

This is a review draft; no runtime permission, Agent, production state, release or deployment changed.

## Review candidate artifacts and proposed integration diff (not yet applied)

- `frontend/src/shared-space-scope-model.ts` is a pure, non-authorizing projection of typed inventory, snapshot/dynamic rules, exclusions and ancestors. It rejects corrupt owner-local ancestry. Only presentational confirmation IDs from an already authorized projection are accepted; nothing is committed.
- `docs/shared-space-scope-review.sql` is a disconnected schema sketch, deliberately not included in storage bootstrap, migration, runtime or browser API. It models one owned slot, revision/freeze, explicit pool/member edges, immutable instance epoch, exact relational receipt and membership intersection. No SQL view is sufficient for native execution. Tests use only SQLite :memory: and synthetic IDs.
- `docs/shared-space-scope-preview.html` is a standalone synthetic interaction demo, not the production console.

**Minimum reviewed runtime diff, still pending:**
1. Add new tables/constraints and migration mapping under `src/storage/sql/` and `src/storage/migrate.rs`; explicitly import only future scoped rows after the capable cluster has safely activated. Keep original receipt, consent, tombstone and audit schema and semantics. Prove rollback while dormant. Add cluster node capability and durable no-downgrade activation under `src/storage/sql/cluster_registry.sql`, node registration/renewal in `src/storage/cluster.rs`; new feature remains off until all nodes support it. Review database lock order before implementing.
2. Add owner-scoped scope intent API to the existing CSRF browser session boundary, use same validated UUID/ownership selection. Do not make MCP tooling, pairing or new client credentials. Scope and invitation acceptance never create an executable instance without the existing native receipt.
3. After review only, augment `MemberDeviceAccess` with distinct membership/instance epochs and update the single authoritative selection in `shared_spaces.rs::member_device_access` with exact scoped-edge and active receipt joins, locked in the reviewed transaction. All existing downstream checks remain; equality and wire binding carry the exact access-instance epoch, not a reconstituted value. Keep the legacy path dormant only before activation; fail closed afterwards. Never replace live OAuth, local consent or route checks with the preview SQL.
4. Implement exact selective revoke in the same authority transaction as instance removal: append the original native receipt + actor + old access epoch to the existing durable member-runtime revocation outbox; do not delete or reuse old epoch. Revoke all applicable instances on member removal, leave, device withdrawal or space deletion; preserve old audit records. Regrant only after exact fresh instance authorization, no old task/result resubmission.
5. Bind every consumer below to the same revoked-instance proof. Ensure all owner device/group mutation paths are frozen/reconciled before dynamic rule eligibility can change, including device disconnect/unpair/local withdrawal, and test SQLite crash boundaries. No production rollout until all negative and positive test cases pass.

| Consumer (current source) | Required integration proof |
|---|---|
| shared_spaces.rs member_device_access / revoke outbox / cluster authority | Cross-account and cross-space forced UUIDs deny; current receipt, parent membership, active instance and exact scope intersect under transaction; revoked epoch never reappears; ACK exact receipt only |
| shared_runtime.rs candidate, current, enqueue, renew, wire execution, publication | Revoke during admitted job and renewal, reject future queue items, no old result; regrant fresh epoch; unrelated member/device family unaffected |
| shared_cluster.rs and cluster_device_control.rs | Owner connection node revalidates actor, epoch, route and capability; stale broker message/old generation denied after revoke and reconnect; mixed incompatible nodes fail closed |
| storage/cluster_device_control_wire.rs, storage/cluster_forward.rs | Exact selector matches current instance, rejects old membership/instance substitution; no new trusted fields from browser |
| shared_call_results.rs and call_retention.rs | Deferred/immediate result recovery and audit remain actor/client/family/epoch-bound; retention cannot resurrect authorization or erase necessary anti-replay evidence |
| file_transfer.rs, file_transfer_auth.rs, storage/cluster_transfer.rs | Exact source/destination endpoint fences; old raw HTTP capability and staged transfer fail after selective revoke, no post-fence bytes, no automatic retry; completed pre-fence commit remains provable |
| device_memory_http.rs | Old member device-memory scope denied on exact revocation; other member's private memory inaccessible; regrant doesn't expose another identity's data |
| shared_device_http.rs and existing console/MCP list projection | Only necessary directory ancestors + exact currently visible devices; pending does not appear in member runtime listing; no private owner group metadata beyond selected ancestors |
| storage/migrate.rs and original sharing SQL/outboxes | sqlite→PG roundtrip preserves exact old and fresh instance epochs, removal audit, receipt; no orphan grant or lost native revoke on restart |
| pinned Agent c8a7a4e protocol and native local sharing | Real Linux/Windows verify old tuple revoked, new instance allowed only with exact current receipt, unaffected tuple remains valid, transfer and family handles reject stale epoch |

Current SQL proof checks only referential/intersection semantics in synthetic SQLite; it does not establish atomic cross-store, PostgreSQL concurrency, runtime/Agent or mixed-node compatibility. Those remain hard gates.

## Inert API candidate (phase 1)

The additive `shared_space_scope_drafts` metadata table is now proposed as
normal Cloud schema, with SQLite-to-PostgreSQL copy mapping and old source
compatibility. Its rows are **never read by existing authorization**. The
separate SQL review projection above remains review-only and is not loaded.

`AIC_SHARED_SCOPE_RULES_PREVIEW=1` explicitly enables owner-only
`GET/POST /shared-spaces/{space}/scope-drafts/{target-account}`. It is absent
by default. The owner account ID represents pool draft, a live member ID
represents that member's draft. Authenticated browser session and existing
CSRF/Origin checks are unchanged. A target must be the verified owner or
an exact currently joined member; foreign/missing/deleted spaces return the
same not-found response. Server resolves references from the owner's own
durable device/group registry, never supplied device ownership or group
labels. Input IDs must be well formed, bounded and unique. Dynamic directory
rules and fixed device IDs are inert; exclusions win, member planned IDs
are intersected with pool planned IDs. The result is explicitly
`effective:false` and does not list or imply actual consent.

GET returns current `target_epoch`, `revision`, draft rule and computed
`planned_device_ids`. POST requires that exact observed target epoch and
revision; stale rejoin or concurrent draft edits conflict instead of
overwriting. PostgreSQL mutations use existing membership→space lock order;
read projection locks rows within the existing browser read transaction.
The draft is not a snapshot across two SQLite files and must not be used
for actual authority, including after an owner changes directories.

There is no production console toggle or apply action in phase 1. The
standalone preview remains synthetic. A later reviewed owner draft editor
must clearly label all draft state as not effective and must not suggest
that saving a draft withdraws an existing device grant. The original device
sharing/member removal entries and permissions remain unchanged.

Tests cover exact owner/member epoch, stale revision/epoch, foreign target,
CSRF, wrong inventory ID, default-off route, member removal and rejoin, and
unchanged actual share grants before/after draft edits. Existing populated
SQLite→PostgreSQL migration fixture now checks preserved draft ID/revision
and rules alongside unchanged paired device data. No native/Cloud runtime
authority, existing grant creation, withdrawal or file-transfer path has
been rewired.

## Phase 2 review: exact application and mutation state machine

Do not interpret phase 1 saved drafts as user-approved authority. Applying a
scope requires a separate owner-only authenticated action showing actual
effective changes, with a fresh target membership epoch and rule revision.
The draft endpoint remains unable to apply anything.

### Safe activation baseline

A scoped deployment must start with no executable legacy whole-space grants
that an old process could still admit. The user permitted future legacy space
cleanup, but execution requires a separately verified maintenance transition:
use existing per-space soft-delete and native exact revoke outboxes, verify
legacy current access rows are empty and retain audit. An offline device
must not delay correctness of Cloud denial; its durable revoke outbox must
remain until exact ACK. A live owner device and its pairing are unaffected.
Do not convert legacy grants automatically into unrestricted new scopes.

Introduce one durable scope capability/activation state in the auth/cluster
authority store. All business AND connection nodes in starting, ready or
draining phases must advertise enforcement; capability registration and
activation serialize using the existing registry lock. Check prior routes,
in-flight family/results/transfers and unsupported node leases; no old node
may still own a live route at activation. A permanent activation marker
must reject incompatible registration, renewal, startup and dispatch even
if an old process had a previous node ID or a stale ready status. Feature
configuration can disable new scope mutations, but never return to legacy
unrestricted reads once activation is durable.

### Scope application and selective revocation

The reviewed authority transaction must validate live browser owner, exact
space, current verified target member and member epoch, draft revision, and
current owner inventory/scope revision. Resolve the pool and member rule
intersection by stable device ID. Classify desired devices as:
1. No current exact share request/receipt: pending; no authority instance.
2. Existing unchanged allowed device with exact active instance: retain epoch.
3. Newly allowed device with exact existing native consent and current
   membership: generate fresh per-device instance epoch once and commit.
4. Removed device, changed parent membership or changed receipt/owner:
   invalidate old instance and persist exact native revoke outbox row in the
   same transaction. No reusing UUID or restoring historical instance.
The action's response is a receipt of committed changes, not a promise of
native ACK. Native ACK and command results remain independently verified.

For automatic dynamic reconciliation, only previously explicit dynamic
scope intent may be applied. A newly selected device must traverse the
existing owner-managed native share workflow first. Existing confirmed
receipt is not sufficient if member scope, pool, target membership or exact
receipt no longer matches. Never mint instance from browser-provided owner,
share epoch or receipt data.

### SQLite split-store crash boundary

Directory metadata is in the relay SQLite file; scope/member/receipt metadata
is in the auth SQLite file. Treat this as a two-store workflow, not a
transaction. A possible design for independent review is serialized
per-owner mutation coordination, with a durable revision/barrier written in
auth before the directory commit, an operation ID and exact affected device
set, then recomputation using durable relay metadata. Existing runtime
admission and publication must deny affected instances from the barrier
commit onward. If the affected set cannot be proven complete, reject the
directory mutation rather than silently continue using stale grants.

The directory mutation itself must remain the existing exact owner operation;
do not replay it on crash. Reconciliation reads currently committed directory
state; if the process died before/after mutation, the durable barrier
remains and prior affected instances are still fenced. Commit exact revoked
instance rows and native outboxes plus new scope revision before clearing
the barrier. Failure to complete reconciliation leaves affected scope
blocked with visible retry/recovery, never falls back to unrestricted legacy
behavior. Do not restore an old epoch to make retry easier. Preserve
unaffected owner/device/member instances and avoid revoking unrelated
devices; if a safe exact affected set cannot be proved, the mutation must
not proceed until a reviewed alternative is available.

This coordinator must audit all existing owner directory/device mutators,
including assignment, move, leaf deletion, pairing/unpair, share withdrawal,
local native withdrawal, member leave and space deletion, and respect the
existing issuer→auth→relay acquisition order. Do not hold any SQL transaction
or mutex across native/network awaits. PostgreSQL may instead use one
reviewed cluster transaction where both schemas share a database; prove lock
order and exact retry discipline before implementation.

### Additional must-pass matrix for reviewers

| Case | Required outcome |
|---|---|
| old node ready/draining/start registration races activation | activation rejects while old compatible enforcement absent; old rejoin or renew after marker rejected, no authority leak |
| old connection socket alive but registry lease expired | old route fenced, no old forwarded enqueue/result/file access |
| owner draft saved during prior active legacy membership | no change to actual grant; explicit application only |
| member invitation accepted without scope | no scoped device; invitation remains same verified identity flow |
| direct and dynamic overlap + exclusion | exclusion wins, exact unaffected grants retain original instance |
| directory move causes dynamic loss | barrier and exact derived revocation precede observable authority change; no stale post-fence dispatch/result/body/commit |
| device moved out then back, or rule removed then re-added | fresh instance; previous native tombstone persists, old lease/file/result never recover |
| new descendant has no local receipt | pending only; no device execution or member listing pretending ready |
| local withdrawal arrives during reconciliation | stale receipt cannot activate; native exact revoke remains durable and visible |
| crash after barrier before relay write, after relay write, before revocation commit, after revoke commit, before unfreeze | restart does not replay operation or restore old authority; reconstruct current intent and prove exact barrier state |
| same space rejoined under new membership epoch | no old intent/instance revived; stale draft revision rejected |
| concurrent transfer commit, revoke and asynchronous terminal result | whichever exact transaction linearizes first is recorded; no replay or post-fence publication |
| duplicate directory names from another owner or arbitrary foreign IDs | deny before any cross-tenant metadata or runtime action |
| unaffected sibling access under concurrent selective revoke | exact instance, lease, file range and committed result continue independently |
| rollback old binary after scoped activation | incompatible server cannot boot/register/serve; compatible rollback retains scoped enforcement |

No Agent code changes are proposed until separate review determines they
are necessary. These are integration design invariants, not proof that
the currently disconnected phase 1 implementation enforces them.

## Phase 2 static-only test candidate

This candidate narrows the existing exact shared membership/receipt query
only after an irreversible database marker. Version 1 without marker remains
legacy; version 2 with marker permits scoped enforcement; any mismatch is
fail-closed. The old binary already refuses account credential schema versions
other than 1 before listening. New marker/version mutation guards prevent
accidental downgrade or deletion, and a separate PostgreSQL registry trigger
rejects unsupported old INSERTs and heartbeat-only UPDATEs.

There is intentionally **no production activation/apply route**. Empty marker
is the normal state. A separate `scope-fixture` non-default Cargo feature
compiles test-only static pool/member apply endpoints; ordinary release builds
do not compile or register them at all. Even that fixture build requires the
named HTTPS fixture mode, exact owner session and CSRF, and the dedicated
synthetic fixture flag (production startup rejects that flag). Isolated
tests populate the marker/version in one transaction in their own temporary
database before any scoped space exists. No production data is involved.

The static candidate keeps one owned active slot, exact pool edges and
immutable per-device instance records including the original local consent
JSON and parent membership epoch. The old native receipt/membership query
remains authoritative and the additional exact scope check only narrows
its returned candidates. Native wire epoch is the fresh instance UUID.
Selective removal records exact old instance and receipt in the existing
durable member-revoke outbox; regrant creates a new instance. Original
whole-share and local withdrawal paths preserve their existing checks.
Re-adding a pool row does not recreate any member grant. Static application
requires explicit existing owned share request and confirmed native receipt
for each member-selected device; pending consent cannot be materialized.

Verification targets: fresh actual SQLite and PostgreSQL store, prior
phase-one old server startup rejection, real named HTTPS/MCP/Linux native
synthetic fixture for selective admission, sibling continuity, old deferred
result/file grant and native background process invalidation, fresh regrant.
Legacy shared-native multiple-space ambiguity tests remain unchanged:
with single owned slot the same physical owner-device cannot legitimately
appear in two newly scoped spaces (device ownership is immutable). Existing
legacy duplicate-space test fixtures are retained for compatibility. All
test results must be checked before considering this candidate usable.

Not implemented: owner-facing actual apply UI/API, production marker
activation/legacy cleanup, dynamic directory reconciliation across SQLite
stores, scoped active-state migration/crash tests, scoped distributed
runtime and actual Windows or third-party ChatGPT host integration. Do not
merge or deploy this candidate as a complete feature. Native MCP protocol
proof does not establish ChatGPT host interoperability.

## Phase 3a isolated dynamic transition crash candidate

The new `cfg(test)`-only `shared_spaces::dynamic_candidate` is an executable
store-level transition proof, not an endpoint or deployable feature. It uses
the existing scope projection and exact static receipt/access-instance methods.
A durable per-owner operation row and all predicted losing instance tombstones
(and the existing native member revoke outbox) commit together before changing
directory topology. An already fenced instance can never be reused. After the
actual directory commit or interruption, recovery projects the *actual* tree,
materializes only still-current confirmed requests/receipts, preserves exact
unchanged instances and clears only the exact matching operation. A second
operation or mismatched recovery ID is refused. Future descendants without a
confirmed receipt are pending; the model does not request native consent.

The isolated subprocess fixture opens real tenant AuthDb and Relay Db files
with their original private-file locks and executes the actual directory move.
It kills the child process at durable boundaries and reopens both files. The
fixture record stores synthetic authored rules and exact IDs; this is not the
future production applied-rule schema. The separate PostgreSQL test uses the
actual relay database holding a session-scoped owner lock, and an independent
real PG connection verifies contention and release. The intended production
coordinator must retain that particular relay session lock across the full
transition/recovery, because a lost auth connection alone must not permit a
stale relay writer to mutate after recovery. SQLite uses original dual-file
process exclusion plus issuer/auth->relay locking.

Not yet wired: applied-rule publication/CAS and durable production recovery
service, phase-3 mixed-version marker/capability, all group mutation entry
points and native receipt confirmation, distributed runtime crash/concurrency,
owner/mobile UI. Do not interpret this test-only proof as a production
activation path or as completion of dynamic directory sharing. Normal
release builds do not compile the candidate functions, new fixture DB tables,
lock helper or subprocess fixture.

### Durable applied-rule publication candidate

The isolated dynamic transition module now saves applied rule revisions
separately from mutable drafts. Publication uses the exact current target
membership/space epoch, observed draft revision, current owner inventory, and
an independent applied-revision CAS. Applied rule write, durable operation
barrier and all predicted losing instance tombstones/outboxes commit together;
a stale revision or already-pending operation rolls back the entire write.
Subsequent draft edits are inert. Reconciliation loads the current applied
rules joined to live exact membership epochs, so removing/rejoining a member
cannot resurrect a previous rule. The SQLite subprocess recovery tests now
read these durable applied rows after killing/reopening both actual stores.

This remains test-only, not a production applied-rule endpoint or activated
schema. The next integration must require a distinct mixed-version capability,
route all mutation/receipt confirmation paths through the relay-session lock,
and never expose a stale static apply route in dynamic mode. Do not enable or
deploy this candidate yet.

## Phase 3c compiled dynamic HTTPS candidate (not production activation)

Mode 3 is accepted only by the explicit `scope-fixture` build in named HTTPS
fixture mode with its dedicated flag. Normal release builds refuse the marker;
production startup rejects the flag, and a separate PG registry capability
fences old static-only nodes from registration and lease renewal. No activation
or destructive cleanup API is provided. A partial restore with active instances
but missing exact applied rule authority fails closed. Offline migration of
active mode3 is not supported: the existing strict known-table migration refuses
unrecognized dynamic-state tables.

The actual browser scope-effective GET/POST routes use the existing owner session,
CSRF, current target epoch and applied/draft revision CAS. Actual directory
assign/move/leaf-delete use issuer/auth -> relay session ownership, project the
predicted tree, commit precise revoke/barrier, execute existing mutation once,
and reconcile the actual committed tree. Existing native consent confirmation
triggers the same recovery under that lock; missing receipt remains pending.
Directory creation/rename cannot change identity-based selected descendants by
itself. Device withdrawal, member/space removal still use existing exact
revocation gates. Static test apply routes are absent in mode3.

Actual dashboard owner scope editor is only shown after the authenticated
mode3 capability; member tree is constructed solely from authorized device path
ancestors. MCP shared paths are added only after exact current grant recheck;
legacy response shape and all native authority checks remain unchanged.

New test workflow exercises actual synthetic HTTPS + Linux native devices,
future descendant pending/confirmation and actual assign/move/leaf-delete, plus
real embedded desktop/mobile Chromium/WebKit scope application/screenshots.
The full results must be verified before readiness, and distributed mode3,
Windows, real ChatGPT host, production activation and legacy cleanup remain
separate acceptance items. No feature is activated in production by this PR.
