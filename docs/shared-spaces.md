# Shared spaces (development candidate)

A space belongs to one account. Members may join multiple spaces. An invitation is scoped to an exact verified email, expires after 15 minutes, is single-use, and stores only a domain-separated token digest. A removed member's outstanding invitations are revoked in the same transaction.

## Boundaries

- The personal device registry and existing device groups remain unchanged. Space metadata is stored with verified accounts in the auth database, not with relay owners who might not have any device.
- Existing users remain personal by default; no enterprise workspace or migration of device ownership.
- Owner and member are the only roles. Owners create invitations, remove members, and explicitly add their own devices. A member cannot invite others, add someone else's device, or re-share a device.
- A future device share must record immutable original device owner, device identity, space identity and an independent share epoch. Member access must be resolved against their own live OAuth account plus local device consent, device grant, live membership epoch, and live share epoch. Device ownership and Agent pairing are not replaced. No impersonation or reuse of owner credentials.
- Revocation must fence new admission immediately and terminate or invalidate affected running operations at exact device generation; unaffected memberships, devices and accounts continue. A re-invite or re-share creates a new epoch, never revives stale authority.
- This branch includes the browser account UI, authenticated device requests, exact native consent and member-specific runtime audit. Invitations return a short-lived code for copying. An explicit owner request with `send_email: true` and `locale: "en" | "zh-CN"` uses the existing configured account-mail provider or the isolated private fixture outbox. The message contains the verified configured origin and code (never a token in a URL). `sent: true` means provider acceptance, not guaranteed inbox delivery. Failure or duplicate suppression preserves the exact new code for manual copying. Code-only requests never send email. Rate reservation and invitation issuance share the same transaction; raw codes are not logged or stored in production. Real shared-device execution remains **disabled in release builds** and requires the isolated debug/TLS fixture. Cross-node execution, the complete tool lifecycle, transfer and local withdrawal must be proven before enabling production execution.

## Candidate account endpoints

`GET/POST /account/shared-spaces`, `POST /account/shared-spaces/accept`, and owner-scoped `GET .../{space}/members`, `POST .../{space}/invite`, `POST .../{space}/remove`; members can `POST .../{space}/leave`. Mutations require the exact live browser session, same Origin, and CSRF. Only the owner sees verified member email addresses. Listing includes `device_sharing_available: false` until execution is verified. The offline SQLite-to-PostgreSQL migrator includes the shared-space tables and accepts old sources without them. Synthetic SQLite and PostgreSQL WSS tests verify exact local confirmation, member file reading, audit, multi-space listing/selection and separate revocation.

## Persistent native family candidate

The device's own pairing never changes. The Cloud may keep a connection-local family keyed by the member account, OAuth client and family, space ID, share epoch, exact local consent and membership epoch. Each job and renewal has a monotonic sequence, and the relay checks the current exact authorization immediately at wire admission and again at result publication. The same family owns its process and search continuation handles. Shared families are never resumed after socket loss; an ambiguous multiple-space request must select `space_id` or `space_name`. Owner-local configuration, pairing, update and shutdown are not member operations. The shared tool policy is a positive protocol list checked by both ends, not a bypass of native OS or MCP permissions.

The persistent-tool stage is pending its own synthetic file/command/search/withdrawal tests. Long foreground calls currently use the bounded synchronous fixture path; durable deferred result delivery and streaming/transfer are separate proof steps. No production activation is authorized.
