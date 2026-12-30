# Cloud v0.4.4

- Redesigned the dashboard into independent Devices, Pairing, AI assistants and Account views with responsive layout, light/dark themes and English/Chinese localization.
- Device management uses searchable, filterable, grouped lists with pagination and accurate online/offline counts. Device action menus omit raw IDs and nonessential technical details.
- Device updates are asynchronous per device. The confirmation closes after submission; only that device shows progress. Other devices remain usable. Success requires that the target version is reported online; an unconfirmed result is shown plainly and is never retried automatically.
- Preserved current pairing, authorization, grant expiry, account isolation and API contracts. No Agent or database schema change in this release.

Independent Cloud release: existing Linux and Windows Agent channels remain unchanged.
