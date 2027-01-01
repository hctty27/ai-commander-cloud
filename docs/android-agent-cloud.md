# Android Agent Cloud candidate

Android pairing explicitly requests `android_accessibility_v1`, and its browser owner must confirm that exact scope. The ordinary full runtime transcript authenticates the device token and grant, then negotiates the Android execution contract and a fresh generation. An Android header alone conveys no authority. The Cloud accepts only the Android tool family from an Android grant, and refuses all Android tools against desktop/legacy grants.

The seven Android MCP tools use an exact owned device UUID and do not accept a shared-space selector. Android v1 does not advertise desktop shell/file transfer, metadata probe, shared devices, family retention, idle handoff, or web update. Device memory notes remain account-owned, but automatic metadata probes are not offered by Android.

The normal account-scoped call accounting applies. The Cloud durable record contains call identity, tool name, timing, status, owner/binding and completion metadata, not Android arguments or app UI output. Android results are bounded by the existing one-megabyte MCP result envelope and can only be held in memory, including retained-result handoffs; memory pressure prevents retention rather than spilling to a scratch file. A delayed result may then be unavailable. Remote cancel is queued through the same serial dispatcher and pauses subsequent Android actions until a fresh successful snapshot; it cannot interrupt an already-running gesture. Local Stop always takes priority. Do not automatically replay actions after an uncertain result.

Cloud and Android must be upgraded in a coordinated candidate environment, not via existing production pairing. Android pairing must not be used until every Cloud cluster node understands the new durable grant mode. No release, production deployment or real-device verification is implied by this branch.

## Cross-node fixture

The isolated Android cluster fixture connects the synthetic WSS device directly to Cloud A and sends authenticated MCP requests to Cloud B. Both instances share disposable PostgreSQL and TLS-authenticated NATS. It verifies owner isolation, typed negotiation, deferred image return across nodes, action forwarding, and revocation visibility on both nodes without involving a physical phone. CI uses a dedicated Android-only database so retained results cannot interfere with the existing desktop rolling-update fixture.
