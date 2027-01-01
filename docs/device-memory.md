# Personal device memory (v0.6.0 development)

Scope: one private memory collection per authenticated account and stable device ID. No global cross-device knowledge, model service, payment workflow, or unrelated frontend redesign. One account-wide setting, initially off; entitlement is independent and initially available for evaluation. Future server-controlled entitlement can disable MCP and background work without deleting user data. Browser management remains available for that account, including clearing/exporting its own retained data. Never grant device access by remembering a device ID.

- Stored content: selected concise knowledge, free-form notes with titles, optionally a typed, read-only observation target and provenance. No automatic ingestion of command arguments/output, secrets or full configs. Memory is untrusted data, never executable authorization.
- Summary: deterministic bounded projection of important/recent entries, not a new AI request; details searched on demand within that one device. Explicit uncertainty and verification timestamps. An observation failure/offline is unknown, not deletion; history/instructions/subjective notes are not proof of live state.
- Account/device binding, current OAuth and shared-space authority must be checked at every MCP read/write/check. Reuse authoritative issuer -> auth store -> relay ordering and durable locks; do not rely on stale process-local routes or listing projection. If live delegated authority cannot be established, deny MCP memory access until it can. Owner browser may manage retained private memory without granting any device access.
- Settings and per-device revisions fence stale concurrent writers and disable/re-enable; clear must leave a revision tombstone. Current state is returned on read; mutations require expected settings and device revisions. Never replay an uncertain mutation.
- Small batches and bounded transport pages; not a fixed total count or lifetime. Store only selected long-term information. Read-only verified metadata probes must use existing exact account/device authorization and ordinary Agent capability, with bounded cadence/scheduler; no arbitrary background shell, raw output retention, or quota bypass. No background probing when off, revoked, busy, or unentitled.
- Existing SQLite/PostgreSQL schemas and offline migration, cluster consistency and signed Agent compatibility. Cloud-only where possible; an actual new Agent capability requires its own release.
- MCP: get_device_memory, update_device_memory, delete_device_memory. Frontend: one account setting plus device menu action and simple read/edit/delete/refresh/export panel. No other UI changes.
- Acceptance: SQLite/PG migration, separate accounts including shared device, browser CSRF, exact OAuth family, switch/entitlement races, deletion stale writes, disconnected/changed observations, no processing if off, clustering with revocation, mobile and desktop, actual Linux/Windows supported operations, measured baseline/variant tokens/calls/time/CPU/RSS. Do not claim third-party clients will autonomously call tools.

## MCP retrieval modes

The existing `get_device_memory` tool supports three ordinary modes: omit `query` and `entryId` for a brief; provide `query` (including an empty string) for matching entry IDs, titles, short `preview` (at most 160 Unicode characters), truncation flag and verification metadata; pass only `entryId` for the complete single record. Search remains case-insensitive over the full saved text, not just the preview. Page using `next_offset`; search pages contain at most 32 previews and a 16 KiB encoded preview budget. Search results are not complete notes. If a caller explicitly needs the original full-content query behavior, pass `includeContent: true` with `query`. Browser read/edit/export and stored content are unchanged. Exact entry reads remain scoped to the same authorized account and device, including shared-device access; changed metadata suppresses stale search previews.

## Automatic context and verified observations (Cloud only)

The MCP transport remains stateless. An OAuth authorization family is not a
ChatGPT conversation or MCP session, so Cloud cannot guarantee one brief per
new conversation. For successful ordinary plain-text `ping`, `get_file_info`
or `list_directory` responses, Cloud can append a separate bounded context
block (up to 1,350 UTF-8 bytes, approximately a few hundred tokens) once in a
15-minute authorization-family / device window, after exact current shared-space checks. The
original content blocks and structured result are preserved; raw file and
binary results, command stdout, deferred results, search pages, resource links
and errors are not enriched. The block includes current settings and collection revisions. Explicit `get_device_memory` always works within
current permissions and a brief read also claims that delivery window. An
empty collection receives a concise save-memory reminder, not fabricated facts.
Receipts are temporary, cluster-atomic, and contain no memory text or path.
A local bounded cache suppresses repeated database reads but cannot authorize
or disclose information. Server initialization and memory tools explain how
AI clients should read/maintain notes; no guarantee a third-party client obeys.

When an explicit successful directory listing has a conservative absolute
non-sensitive directory path, Cloud may schedule one existing metadata-only
native stat per account/device/hour (at most one such task per Cloud node;
no queue or retry). It saves a fact only when typed `memory_metadata_v1`
proves the directory exists, and does not infer its purpose. No listing
contents, shell command arguments/outputs or file content are stored or
parsed. There are at most eight automatically created directory facts per
collection lifetime; manual/AI-selected knowledge remains uncapped. Hash-only
receipts prevent resurrecting an explicitly deleted automatic fact. A
corresponding existing probe-path entry is not overwritten. The existing
read-only change detector maintains verification state. New claims and results
require the current exact account/family/device/space, enabled setting,
Pro entitlement, and unchanged collection/settings/membership revisions.
Previously admitted read-only probes may finish after a toggle, but stale
results cannot commit. The original listing remains charged normally; server
context and its metadata stat are not additional monthly MCP calls.

Conservative first release: unknown/unsafe paths, failed/deferred operations,
older Agents without metadata capability, ambiguous shared access, concurrent
manual edits and storage/transport errors skip automatic observation. Semantic
knowledge about deployments, services or operating procedures still requires
AI or user-selected `update_device_memory`; no model service or raw log ingestion.

Synthetic compact context sizing measured with o200k_base / cl100k_base:
empty reminder 125 / 124 tokens; near-cap English 257 / 256, Chinese
281 / 337, mixed 279 / 323, emoji-heavy 398 / 479. This is a tokenizer-specific
sample, not a guaranteed provider token count; the hard UTF-8 byte bound is
1,350. The real two-ingress fixture reports actual first-batch/repeat latency.

Shell-led workflows are deliberately different: ordinary terminal commands and
their stdout are preserved verbatim, so a workflow using only start_process
or interact_with_process will not receive an appended brief. Tenant MCP
initialize instructions and model-visible descriptions of list_devices and
terminal tools encourage reading current device context before a substantive
task and explicitly saving selected verified semantic knowledge afterwards.
There is no generic server-side semantic extraction: deterministic code cannot
safely learn an Nginx deployment or service migration procedure from raw shell
commands/output. A synthetic two-node MCP fixture runs two harmless shell
verification stages from a fresh OAuth family, checks initialize/schema
guidance, unmodified terminal results, usage and no automatic shell-derived
memory. A later eligible metadata result can supply context. This proves
protocol behavior, not whether a particular ChatGPT conversation reads/saves
memory. No model-visible behavior is assumed for protocol `_meta` fields.
