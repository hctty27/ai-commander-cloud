# Cloud v0.6.1

- Device memory uses the existing `get_device_memory` tool: default reads return the brief; keyword searches return compact previews with exact entry IDs; `entryId` retrieves the full selected note. An explicit `includeContent: true` query retains the previous full-content response. The tool description advertises all modes; clients caching old schemas may need to refresh.
- Searches page at most 32 results with a 16 KiB encoded preview budget and search the complete stored content, even when the match is beyond the preview. Exact entry reads enforce the current account, device, and shared-space authorization. Stale/changed status remains visible; changed objects suppress the obsolete preview.
- No change to stored memories, per-entry storage limits, browser editing, exports, probe scheduling, database schema, or Linux/Windows Agent releases. No migration needed.
