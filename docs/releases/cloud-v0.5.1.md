# Cloud v0.5.1

- Rebuilt the Cloud console for responsive desktop and mobile use. Device
  grouping, search and paginated device lists, pairing, shared spaces,
  authorized clients, usage and account settings remain available. Device
  updates are independent asynchronous actions, and cross-tab account
  switches invalidate stale browser views rather than mixing identities.
  English/Chinese, dark/light themes and keyboard/touch operation are
  retained. Cloud still serves the deterministic static assets; no production
  Node.js service is required.
- Shared devices support raw HTTP upload/download in standalone and supported
  clustered named HTTPS deployments. Both the actual member's OAuth bearer
  and a distinct per-transfer capability are required. The physical owner's
  identity, exact share/member epoch, device-local consent, generation and
  route fences remain separate. Private TLS carries bounded file streams;
  NATS remains the control plane. Mixed clusters with a live v0.5.0 peer
  do not admit new delegated HTTP transfers until all live peers support
  the feature; personal transfers and shared device-to-device copy retain
  their existing routes. Drain using the documented rolling procedure.
- User-selected public HTTPS attachment imports work for shared devices via
  the existing structured attachment contract, with public-address DNS
  validation, HTTPS certificate verification, checked redirects, bounded
  staging and independent authority checks before native commit. Arbitrary
  credentials, private-address destinations and unsafe redirects are not
  accepted. Synthetic isolated provider tests exercise this contract; this
  does not claim live integration tests with every third-party provider.
- Corrected PostgreSQL authorization/heartbeat lock ordering, with fresh
  exact permissions on buffered transfer release and staged upload commit.
  Revoked members, devices, locally withdrawn consent and OAuth families
  lose further access; independent grants survive. Transfer results retain
  explicit interrupted/uncertain outcomes rather than replaying an
  unconfirmed native operation.
- Bounded shared HTTP microbatching reduces per-frame authorization overhead
  without caching authorization. In one local debugging comparison of the
  same 32 MiB file through the same two-node PG17/TLS NATS setup and the
  signed v0.5.0 Agent, the shared path moved from 2.09–3.03 MiB/s in two
  samples to 11.01 MiB/s in one sample; the matching personal sample after
  optimization was 30.67 MiB/s. These are controlled local debug measurements,
  not Internet throughput or a production benchmark.
- SQLite remains supported in standalone mode. Agent versions remain v0.5.0:
  this is a Cloud-only release and does not force Agent upgrades. Devices
  lacking the native advertised sharing capability retain personal behavior.
  Existing personal data, pairings and independent platform update streams
  are unchanged.
