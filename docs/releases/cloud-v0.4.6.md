# Cloud v0.4.6

- Web Agent updates acknowledge accepted work immediately; the native worker
  continues if the browser reloads, closes, or cancels its response.
- The authenticated device list reports the current attempt across refreshes
  and reconnects. Successful installation is reported only for the exact
  authenticated running target version.
- Preserve signed release checks, exact offer identity, active-work refusal,
  and current device/account authorization. Existing callers retain their
  response contract; no automatic retry or device upgrade is introduced.
- Deferred MCP call results now expose actual text, errors and supported rich
  blocks in standard tool content while preserving the existing structured
  polling envelope, exact access checks and ephemeral result retention.
- Cloud-only update; Linux and Windows Agent versions remain independent.
