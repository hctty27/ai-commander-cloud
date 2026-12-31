# Cloud v0.6.0

## Private device memory

- A single account-wide opt-in enables private, per-device notes and a compact summary. Owners and members of shared devices have separate memory; sharing a physical device never shares another account's notes. Users can edit, export or delete retained notes in the console. Turning off memory disables AI access and background checks without silently deleting the user's notes.
- MCP read, update and delete operations validate the current exact account and device/share grant. Revision checks prevent concurrent edits from silently overwriting one another. Memories are context, not proof of current state or executable instructions.
- New compatible Agents advertise a metadata-only capability. Optional explicitly registered local paths can be checked at low priority without reading file contents or charging the monthly tool quota. A change or missing object invalidates the old summary; unknown or stale objects require fresh verification. Older Agents remain compatible; their paths cannot be independently checked with this capability.

## Retention

- Ordinary, known-outcome call metadata expires after seven days in bounded cleanup batches; active or uncertain calls, reservations, recovery/deduplication fences, security and authorization audits, and unclassified legacy records are preserved. Monthly usage aggregates are not removed. Immediate result lifetimes are unchanged.

## Google account sign-in

- A new Google sign-in with verified identity and an eligible verified email can create an independent account when self-registration is enabled. Existing linked accounts continue to sign in, verified email conflicts require signing in to the existing account and explicitly linking, and failures are presented with localized, actionable messages.

## Deployment

- Compatible with existing PostgreSQL cluster and standalone SQLite. New schema changes are additive. Roll Cloud nodes one at a time and retain the exact previous signed release for rollback. Use matching Linux and Windows v0.6.0 Agents for the new optional metadata-check capability; older Agents continue to operate. The Web bundle is compatible with this Cloud release; deploy it only together with or after the compatible backend.
