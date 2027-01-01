# Cloud v0.7.1

Reliability patch on Cloud v0.7.0. Membership, operator console and abuse protection are unchanged.

- Retry confirmed PostgreSQL serialization rollbacks (SQLSTATE 40001) in the call-metadata settlement transaction only, with a bounded backoff and fresh grant, device, generation, fence and quota checks. The original Agent operation is never retried. Unknown commit outcomes and unrelated errors still fail closed.
- Avoid planned legacy connection handoff while terminal output has been collected recently. The brief five-second quiet period lets active output readers finish, without altering Agent authorization or claiming that all idle output has been consumed. Recheck in-flight work under the handoff admission gate.
- Operator cluster status distinguishes active connection guards from database-published routable leases. Rolling-update tests require usable new routes as well as the existing connection and exact pairing assertions.

Cloud-only release. No new database schema, Agent version, protocol, payment integration or change to the staged commercial activation procedure. Keep commercial enforcement inactive until both Cloud nodes have completed the verified rolling update.
