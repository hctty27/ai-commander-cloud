# Cloud v0.4.5

- Added a personal, per-account monthly remote tool-call allowance (10,000 by default), anchored to account creation in UTC. Short calendar months use the last day and the original day returns in longer months. Local MCP remains independent and unmetered.
- Added the authenticated, read-only Usage dashboard and account-scoped MCP usage lookup. Shows completed calls, currently reserved calls, remaining allowance and the exact next reset time without recording command contents.
- Reserve once per logical operation, settle on a confirmed device outcome, refund on disconnect/timeout, and never charge status polls, cancellation or internal transfer chunks. An already admitted task can finish across its allowance boundary.
- Added durable, narrowly scoped counters to both SQLite and PostgreSQL. Existing accounts begin with zero newly metered calls; no historical charge or account changes. Offline migration preserves quota data. No subscription checkout, payment integration or Agent upgrade.
