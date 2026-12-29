# Cloud v0.4.0

## Changes

- Personal device groups and sorting; device aliases and physical host names remain independent.
- Independently signed Linux and Windows release-channel hot reload without restarting the Cloud.
- Native device-to-device file copy with authenticated, encrypted direct LAN attempts and bounded raw-binary relay fallback. Destination commitment verifies the complete SHA-256 and size; default no-overwrite. Native transfers up to 1 GiB, temporary HTTP attachment spool up to 128 MiB per file and 32 MiB per request.
- MCP transfer tools accept OpenAI's documented file reference schema and provide temporary scoped download resource links. Generic clients may use the scoped HTTPS upload/download workflow. Actual ChatGPT host-provided attachment fetching and native conversation attachment rendering have not yet been verified; a returned link is not a native attachment. Direct connection is best-effort on an eligible private LAN, not universal NAT traversal.

## Compatibility and limits

Existing agents remain compatible; native transfer requires both endpoints to negotiate the new binary protocol. Transfers stay within the original authenticated account/client and device grants. No implicit overwrite, cross-account sharing, or persistent file bucket. Temporary downloads and transfer state expire after ten minutes. Cancellation stops newly queued operations; an already dispatched bounded hash or atomic commit may finish before cancellation is observed. If commitment is uncertain, inspect the destination before retrying. Backend SQLite/PostgreSQL and older native Agent regressions were verified. Production WAN/Cloudflare ingress and actual ChatGPT attachment-host behavior remain unverified.

Cloud publication does not update running instances or installed agents. Activate independently signed platform channels and deploy the verified immutable image separately.
