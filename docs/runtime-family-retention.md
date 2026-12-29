# Runtime task ownership and reconnect behavior

The optional authenticated **runtime family lease v1** capability scopes native
owned terminal sessions, search handles, and file/directory continuation handles
to the exact live account, registered client, and OAuth grant family. Caller
arguments, browser cookies, and labels do not supply this authority. Two
independent grants using the same client ID still have different owned handles.
Plain jobs are not a fallback after this capability is negotiated. Old peers
without the exact echo keep their original behavior.

A healthy Cloud renews each exact authorized native lease periodically (10 seconds;
30-second monotonic lease). Native expiry is independent of the socket and Cloud.
Current family validity and current device pairing/grant are checked on admission,
renewal, reconnect, and result delivery. Revocation or refresh-token replay ends
that origin's owned handles, not other clients' handles. An account/browser logout
without grant revocation is not a device revoke. Device unpair/revoke, explicit
stop, native consent changes, and verified update shutdown terminate the applicable
runtime. Already committed OS effects cannot be undone.

On a recoverable transport interruption, the device is **offline**, not connected.
A short reconnecting hint means Cloud has an unexpired, currently authorized
retained lease; it does not promise successful resumption. No new jobs are sent
while offline. The same running Agent and Cloud may reestablish previously issued
family leases on a fresh authenticated generation only when nonce, pairing grant,
family identity, lease deadline and monotonic operation sequence all verify. A
Cloud restart deliberately loses this transient state; unknown or expired leases
are rejected and their native owned resources cleaned up. No caller job is
replayed. If a family had a synchronous invocation still executing at the time
of loss, the native runtime conservatively clears that entire working family
context rather than guessing which of its handles remain coherent. Other idle
current families can still recover their earlier background handles. An
interrupted foreground operation can have an uncertain outcome.
Polling metadata reports `interrupted` and `outcome_uncertain` when execution may
have started. Complete new call payloads are ephemeral as described by the
metadata-only result policy; prior history is not deleted.

File transfers continue to use their separate exact transfer context, native
staging and atomic publish checks. They are **not** resumed automatically across
transport generations. If an active transfer origin is revoked while a native
hash exchange is outstanding, the existing exact cleanup may require a brief
transport reconnect. Other current unexpired family background handles may survive
that reconnect; availability is not promised during it. An old download grant
cannot be used to obtain data after revocation. A source/sink commit with an
unknown outcome is never implicitly retried or overwritten.

Signed updates refuse active pending or native owned work and require a fresh
manual confirmation after a known Busy result. An accepted handoff is only
reported as requested; verify the subsequent running version. A deliberate stop
is a separate explicit decision and can interrupt existing work. No delayed
automatic update or task replay is scheduled.
