# Native file transfers

Cloud file transfers require an authenticated OAuth account/family with an authorized personal or explicitly shared paired,
online Agent that negotiates both the core and binary transfer capability.
Existing Agents and ordinary MCP tools are unchanged. The transfer tools never
grant additional OS permissions and do not serve a public file repository.

- **ChatGPT input**: `upload_attachment` accepts the documented native
  `openai/fileParams` file reference (download_url and file_id, optional mime_type
  and file_name). A user-authorized reference can use a public HTTPS origin
  with a valid domain name and port 443. Each of up to three redirects is
  independently validated, resolved and pinned to globally routable addresses
  with verified TLS; private/special networks, IP literals, userinfo, fragments,
  proxies, and ambient credentials are refused. No Referer or raw URL is logged.
  A file_id alone is not a reusable transfer grant.
- **Other MCP clients**: `prepare_file_upload` returns an exact one-file
  HTTPS endpoint and a short-lived authorization header. Send the local file
  with `curl --data-binary @local-file -H 'Content-Type: application/octet-stream' -H 'Authorization: AICTransfer <returned-key>' <returned-url>`.
  The endpoint is already bound to the requested native device/path and cannot
  select a new destination. For an explicitly shared device, the endpoint
  requires the requester's valid OAuth `Authorization: Bearer <token>` and
  the separate returned `X-AIC-Transfer-Capability: <key>` header. Do not use
  the personal `AICTransfer` authorization header, browser cookies, or a
  different client's OAuth grant for a shared transfer. Never publish or log
  either credential.
- **Download**: `download_device_file` produces a private link; wait for
  `file_transfer_status` to show ready. Open the link in the same signed-in
  account's browser, or use the returned one-transfer authorization header.
  A ready transfer also returns an MCP resource-link content item. This is a
  downloadable HTTPS link, not a claimed native ChatGPT conversation attachment. No public or reusable URL. Shared downloads require the same two headers above; browser login alone is insufficient.
- **Device to device**: `copy_device_file` attempts a bounded authenticated
  ephemeral direct TLS transfer only when both current Agents advertise direct
  capability. Otherwise the Cloud streams raw binary chunks (1 MiB, two-chunk
  pipeline). If direct fails, both native peers must acknowledge abort/cleanup
  and the exact staged offset before relay fallback. No NAT traversal promise,
  and no retry after an unknown commit outcome.
  With compatible current Agents and actual accepted TLS socket evidence,
  a separate one-time public-direct attempt is possible after confirmed LAN
  cleanup. Cloud uses only the observed source and destination global IPs,
  never an address supplied by the MCP caller, DNS, or forwarded IP headers.
  The source must actually own the observed global IP on its WSS interface;
  the destination may make an outbound-only connection from its real private
  interface through NAT, provided the observed public egress is unchanged.
  The source listener checks the exact destination peer; the destination
  pins the source's ephemeral TLS identity, and both authenticate the
  one-transfer secret and exact device/transfer identities. A proxy/tunnel that
  hides peer IPs (including the current production tunnel) safely retains
  LAN/relay fallback; no inbound firewall, UPnP, NAT traversal or global
  reachability is promised. A failed public attempt must also confirm exact
  staged offset and terminal cleanup before relay resumes.

`file_transfer_status` reports phase, staged bytes, size, digest and transport
without file contents. A failed transfer reports a safe, operation-specific
`failure` code and, where appropriate, a recovery hint rather than native
paths, raw errors, or credentials. `destination_path_not_found` means a
required path or directory was not found when preparing the destination.
Use normal authorized `get_file_info` to check the requested parent; if
confirmed absent, explain it and ask the user before calling `create_directory`.
Only after permission and successful creation should the caller retry the
original transfer. Expired attachment references need a fresh user attachment.
Older Agents may only report `destination_unavailable` instead of a precise
cause. `commit_uncertain` never guarantees whether publication happened:
inspect the destination before doing anything else; do not blindly retry.
`cancel_file_transfer` invalidates the transfer and
uncommitted data. Each HTTP request is capped at 32 MiB (below Cloudflare Free/Pro's
published 100 MB maximum for proxied requests; a zone may configure less).
For larger files or resume, send successive contiguous HTTP
Content-Range intervals (`bytes START-END/TOTAL`) to the same endpoint;
the response reports the exact next offset. A duplicated/gapped interval or
changed total is refused. Downloads accept a single `Range: bytes=START-END`
or open-ended range. Resume is limited to the same live device generation and
same current OAuth grant family; disconnected/revoked/expired transfers cannot
silently restart.

Transfers are limited by the current peer's native capability, OS file offset
and available resources, not fixed per-account/global file counts. The existing
v1 native transfer protocol accepts at most 1 GiB and expires native work after
ten minutes. A matching v2-capable Agent uses the actual OS file-offset and
filesystem/resource limits instead (portable signed 64-bit file offset, not a
product quota). A mixed transfer respects the older peer. Authenticated v2
hashing emits advancing bytes and uses an idle deadline instead of an absolute
operation duration. Cloud queues same-device native operations in order and reserves
bounded memory against actual host/container availability. Anonymous private
scratch uses actual filesystem free space with a five-percent reserve for the
OS, rather than a fixed aggregate scratch quota. Idle transfer entries and
unused authenticated links expire; genuine transfer progress renews the idle
lease. Exact same-family status can renew a ready link before idle expiry and return
a fresh one-transfer authorization header if the previous key is near expiry;
raw link use alone cannot extend its capability indefinitely. Active HTTP
response bytes can keep the scratch alive while the original authorization
remains current.
Cancellation and expiry close the shared download file, not just its registry
entry. Scratch is not persisted across restart. Agent checks exact
source identity and SHA256, stages writes privately and commits atomically.
Existing destination files are never overwritten. Explicit overwrite is
currently unsupported rather than silently weakening no-clobber behavior.

The official ChatGPT file-input format is documented at
https://developers.openai.com/plugins/reference (Define file inputs).
Actual host availability depends on the client; a generic remote MCP client
does not automatically gain access to arbitrary local attachments.

Cloudflare per-request plan limits: https://developers.cloudflare.com/support/troubleshooting/http-status-codes/4xx-client-error/error-413/
