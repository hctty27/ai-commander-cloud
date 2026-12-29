# Long-running MCP calls

If a tool returns a call_id, use get_tool_result with that exact ID. list_remote_tool_calls lists retained deferred calls; pending or executing means the operation is not finished. Interrupted means the outcome could be uncertain: inspect the actual state before deciding whether a new operation is safe. Only a legacy approved terminal review uses its review_id as the exact call_id; the current relay cannot create new reviews. Do not resubmit a blocked or previously approved command. Results are bounded and retained separately from metadata-only audit in the private relay database. Retained call counts are not vendor monthly usage or billing quotas.

In tenant mode, up to 512 calls per account (8192 across the relay) can be pending or executing. Each account separately retains up to 512 finished results. When a call finishes, the relay keeps its result and expires an older result from that account if necessary, preferring to keep deferred results. Fetch deferred results promptly: even unread results can expire when that account fills its history. Fetching does not consume the result.

See the [Linux device installation guide](../device-install.md) for local installation, origin, state and permission details.
