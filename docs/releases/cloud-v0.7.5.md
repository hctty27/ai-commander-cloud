# Cloud v0.7.5

Cloud-only release following v0.7.4.

- Personal device directory tree with nested folders; ungrouped devices appear at the root. Existing account-scoped groups and device membership remain unchanged.
- Desktop and mobile folder navigation, collapse/expand, search, creation, rename, and movement. Leaf deletion returns its devices to the root without deleting their records.
- Additive MCP `group_path` with prefix filtering; legacy leaf fields and exact legacy disabled-mode HTTP response preserved. Directory metadata does not grant permissions or expose private owner grouping to shared-only rows.
- Additive SQLite and PostgreSQL parent-edge storage, migration and concurrent-cycle protection. Follow `docs/device-directory-tree.md`: roll all Cloud roles with the feature off, verify compatibility, then enable `AIC_DEVICE_TREE_ENABLED=1` consistently on business workers and roll business only. Keep compatible readers/writers after nested changes.
- CI uses the tested parallel Cloud integration groups. The existing unified Cloud binary, Agent protocol and authorization are retained; no separate Agent release.
