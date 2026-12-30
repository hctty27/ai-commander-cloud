# Shared spaces (development candidate)

A space belongs to one account. Members may join multiple spaces. An invitation is scoped to an exact verified email, expires after 15 minutes, is single-use, and stores only a domain-separated token digest. A removed member's outstanding invitations are revoked in the same transaction.

## Boundaries

- The personal device registry and existing device groups remain unchanged. Space metadata is stored with verified accounts in the auth database, not with relay owners who might not have any device.
- Existing users remain personal by default; no enterprise workspace or migration of device ownership.
- Owner and member are the only roles. Owners create invitations, remove members, and explicitly add their own devices. A member cannot invite others, add someone else's device, or re-share a device.
- A future device share must record immutable original device owner, device identity, space identity and an independent share epoch. Member access must be resolved against their own live OAuth account plus local device consent, device grant, live membership epoch, and live share epoch. Device ownership and Agent pairing are not replaced. No impersonation or reuse of owner credentials.
- Revocation must fence new admission immediately and terminate or invalidate affected running operations at exact device generation; unaffected memberships, devices and accounts continue. A re-invite or re-share creates a new epoch, never revives stale authority.
- The current candidate implements browser-authenticated metadata membership/invitations. **No shared-device access, live email sender, or dashboard is enabled.** The invitation endpoint returns one short-lived token for copying, not a delivered email. Native permission protocol, per-call auditing, cross-node routing and revocation tests must precede enabling execution.

## Candidate account endpoints

`GET/POST /account/shared-spaces`, `POST /account/shared-spaces/accept`, and owner-scoped `GET .../{space}/members`, `POST .../{space}/invite`, `POST .../{space}/remove`; members can `POST .../{space}/leave`. Mutations require the exact live browser session, same Origin, and CSRF. Only the owner sees verified member email addresses. Listing includes `device_sharing_available: false` until execution is verified. The offline SQLite-to-PostgreSQL migrator supports all four new tables together and still accepts an old source without any of them.
