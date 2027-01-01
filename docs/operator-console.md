# Operator console (Cloud)

The operator surface is distinct from the existing authenticated user console.
Visit `/operator`; the namespace `/operator-api` never accepts ordinary
account sessions, MCP OAuth grants or Agent credentials as operator sessions.
Do not expose an admin API through MCP. There is no operator username, public
registration, reset link, payment, or role system.

Set `AIC_OPERATOR_PASSWORD_HASH` on every Cloud node to the same Argon2id PHC
string generated offline, using Argon2 v19, m=65536 KiB, t=3, p=1 (and random
salt of at least 16 bytes, digest at least 32 bytes). Do not put a plaintext password or PHC into source control. An absent
or invalid PHC disables the operator API; no default password. Restart all
nodes to rotate it; the old password hash generation invalidates its sessions.
Enable operator access only after all cluster nodes have the same release
and credentials. The operator cookie is HTTPS-only, HttpOnly, SameSite Strict;
mutations additionally require the exact configured public Origin and CSRF
header. Login attempts are globally bounded in shared Auth storage and KDF
work is serialized per process; session lifetime is eight hours.

The overview operates on counts and non-payload metadata. The user list is
paginated and restricted to account identity, verified mailbox, creation date,
devices count and membership/abuse/account status. Account disabling blocks
new browser/MCP authorization checks; it is not equivalent to pausing new
MCP work (abuse controls allow recovery of already-started work). Neither
deletes account records. Membership and bonus changes use the shared
membership service and optimistic member/plan revisions. Every mutation
requires a reason; an append-only audit event records metadata in the same
transaction as the change. No command arguments, tool output, device files,
private memories, authentication secrets, or payment records are displayed.
The audit reader merges the two stores because SQLite uses separate files.
Current-month bonus does not rewrite historical consumption.

The membership staging state is visible but is not activated by this console.
Activation requires coordinated deployment of the compatible Cloud cluster.


The overview explicitly distinguishes durable account admission/throttling totals
(shared database, all Cloud nodes; denied bursts are coalesced and can lag) from process-relative ingress-overload and
relay payload bytes (the current serving Cloud node only). Registered live
peer node IDs and phases are read from the existing cluster registry, without
requesting internal endpoints or exposing peer addresses/secrets. No invented
fleet-wide byte/overload totals are shown. Offline peers' counters are not
guessed; refresh may select a different current node behind the gateway.

### Operator layouts

The operator console uses a separate desktop sidebar and user rows, and a touch-first mobile navigation and user-card layout (including landscape). Both share the same API, session, CSRF contract and editing forms. Compact dialogs become mobile bottom sheets; no horizontal page scrolling is required. Restrained Liquid Glass material has solid fallback, accessible focus, dark mode and reduced-motion/transparency support. Actual Chromium and WebKit browser fixtures exercise login, overview, search, account actions, plans, audit and 320/390/landscape/desktop viewports.
