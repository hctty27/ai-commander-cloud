# Personal device directory tree

Groups continue to be account-scoped presentation metadata, never an authorization input. Existing groups remain root folders; ungrouped devices appear as direct root items. Only a new parent edge table is added: existing name keys, device memberships, ownership, sharing and selection remain unchanged. Folder names remain unique throughout one account (case-insensitive), including across distinct parents, so old versions never interpret duplicate names ambiguously. Deleting a leaf removes only its folder membership; paired devices return to root. Move its child folders elsewhere before deleting a non-leaf.

## Rollout

1. Roll all Cloud business readers/writers and connection workers to the compatible release with the default flag unset. This phase uses the old root-only write semantics and additive new table. Existing groups/memberships need no backfill. Do not enable the feature mid-rollout.
2. Verify all live nodes are running the compatible version and have passed readiness and cross-node group read/write tests.
3. Set `AIC_DEVICE_TREE_ENABLED=1` consistently on all business nodes; roll those nodes safely using existing blue-green procedure. No Agent upgrade or credential change. During this activation roll, the other compatible nodes still read the real parent edges and retain all old operations, but only enabled nodes accept nested writes. Refresh dashboard after activation.
4. Do not roll back to an incompatible pre-tree writer after nested mutations. Disabling the flag stops nested creation/moves without deleting parent edges; use the compatible version to read/flatten explicitly if needed. Normal cloud startup remains additive. SQLite to PostgreSQL migration preserves folder edge rows; use the new migration binary, not an obsolete importer.

The existing `list_devices` retains exact leaf `group_id` and `group_name`. It adds a root-to-leaf `group_path` array; no group is `[]`. Private owner metadata is not shown on shared-only rows. A `group_path` filter matches a complete case-insensitive prefix (including subfolders), `[]` selects owned root devices; older ID/name filters retain exact leaf semantics. This filters only already-authorized rows and does not authorize devices.
