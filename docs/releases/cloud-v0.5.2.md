# Cloud v0.5.2

- Optimized PostgreSQL shared HTTP file-transfer authorization and storage queries while preserving exact member, share, device, generation and route fences. Personal and shared paths retain fresh authorization; no permission caching or expanded access.
- Fixed durable cluster stop and heartbeat ordering so a sealed node remains live until its stopped state is confirmed. Rolling drains retain existing task and connection handling.
- Expanded regression coverage for clustered shared HTTP, tenant operations and native Linux UID 0 integration. SQLite remains supported for standalone deployments.
- In a controlled same-host ABBA comparison of 32 MiB transfers, shared path median improved from 0.641 s to 0.2915 s (49.9 to 109.8 MiB/s), with P95 from 0.667 s to 0.327 s. Personal throughput improved from 177.3 to 351.6 MiB/s. These are local measurements, not Internet throughput guarantees.
- This is an independent Cloud release; existing pairings and separately activated Agent update channels are retained. No protocol revision change is required.
