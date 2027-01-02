# Dynamic scope activation and legacy cleanup — operator candidate

**Do not run a production activation using this draft.** Current ordinary
release builds reject marker 3. The isolated build and test marker have
proved the candidate behavior, not a finished production activation binary.
No live database, Agent or deployment is modified by this document.

## Safe order and explicit boundaries

1. Rehearse on restored disposable copies of both relay/auth data stores or
   the shared PostgreSQL database. Verify the signed exact Cloud build and
   the unchanged Agent compatibility evidence. Never restore one SQLite
   file independently of the other; record the exact backup checksums and
   schema/compatibility version, and test restore on an isolated node.
2. Do not SQL-delete legacy spaces, requests, consents, member epochs or
   native revoke outboxes. The existing owner-authorized API must perform
   the real space deletion/revocation, including local native revoke and
   audit/tombstones. This is destructive to the old space membership/intent;
   separately authorize it for affected owners. Device pairing, personal
   files, account membership and ordinary devices are not deleted.
3. Wait for scoped member runtimes/transfers to finish or be revoked by the
   existing exact fence, and verify pending native member revoke outboxes.
   Offline devices or unsent revocations are a blocker to an unattended
   transition, not a reason to drop pending rows. Keep negative consent
   receipts, deletion tombstones and audit history.
4. Drain ingress/business work and then connection nodes. Stop every Cloud
   process. If clustered, verify no starting/ready/draining node with an
   unexpired database lease, no residual active dispatch or remote call,
   and no independent old binary. PostgreSQL NATS and persistent data need
   not be destroyed or restarted. This is a one-time maintenance window,
   not a promise of seamless activation; normal post-activation business
   publishing and native connection handoff are a separate test target.
5. Run the read-only `scripts/plan_dynamic_scope_activation.py` against the
   stopped SQLite files. It reports only counts, never credentials or rows.
   For PostgreSQL, `--postgres` uses standard libpq connection settings
   and a read-only repeatable-read transaction over `aic_auth`, `aic_relay`
   and `aic_cluster`, including live leases, admitted dispatches and live
   transfer routes/sinks. `--postgres-standalone` is allowed only for a
   database which has no cluster schema. Existing cluster data always
   requires the full checks. A green count is necessary, never sufficient:
   it does not prove the process is stopped, signed binary is ready, backups
   restore, or native applications have no in-flight side effects.
6. Once a normal release supports mode 3 and an independent review allows
   activation, the offline operator tool must acquire both SQLite file
   locks (same private file/owner checks as Cloud) or the PostgreSQL global
   startup/advisory barrier, then check the same predicates again under the
   correct transaction. Reject nonempty active spaces/requests/instances,
   pending revokes, active calls, any old/live nodes, missing schema or
   ambiguous state. Set the irreversible scope marker and compatibility
   version 3 in one durable auth transaction. Never activate by setting an
   environment variable or by editing only the version row. This step is not
   exposed in this draft's production release.
7. Start only compatible nodes, verify old registration/renewal and old
   binary startup are denied, both business and connection nodes are healthy,
   and normal personal device access survives. Check new space creation,
   empty default scopes, exact receipt gate, pending future descendants and
   selective revoke. If a check fails, block new shared admissions and fix
   forward with a compatible build. Never roll back to an old binary or
   flip mode 3 to version 1/2. A full disaster recovery to a pre-activation
   backup requires explicit downtime and separate restoration approval.

## Operator candidate status

The read-only SQLite planner is intentionally not an activation command.
The current candidate has separate fixture-only activation in a fresh
synthetic DB for 2+2 CI. Production activation code and exclusive offline transaction tests remain
required before this can be called release-ready. Active-state DB engine
migration remains blocked pending an exact supported migration and crash
validation. Do not repurpose the synthetic SQL for real accounts.
