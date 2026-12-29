# Public-direct transfer behind a trusted proxy

## Current verified behavior

Public-direct v1 accepts only the global address of the actual TLS socket
peer observed by Cloud for the current authenticated Agent generation. It
does not treat Forwarded, X-Forwarded-For, or CF-Connecting-IP as authority.
The source must locally own the same globally routable address on its WSS
interface; the destination makes an outgoing, exact peer-pinned TLS
connection. Private-LAN direct is attempted first, and a failed direct
attempt requires confirmed two-peer cleanup before binary relay fallback.
No NAT traversal, port mapping, or firewall modification is performed.

The isolated routed Linux test exercised actual native peers with distinct
global-shaped addresses, a real authenticated Cloud socket, byte/SHA-verified
direct transport, unreachable-route fallback, forged forwarding-header
refusal, cancellation before publication, and account/revocation isolation.
Those addresses and interfaces had no route to the Internet. This is not a
WAN throughput or live production tunnel test.

## Current Hong Kong limitation

The Cloudflare Tunnel connects through a private bridge to Cloud. The
Cloud accepted socket identifies the private tunnel peer, not the public
Agent. Therefore this deployment currently does not enable routed public
direct from that observation. Existing LAN direct and relay fallback still
work. Do not open the origin or trust arbitrary forwarding headers merely
to enable the feature.

## Possible future authenticated ingress observation

This is a design, not a configured or supported production integration.
Before any deployment, verify that the chosen ingress primitive observes
the actual external connection address and supports the WebSocket upgrade
without trusting caller-injected or subrequest-derived address headers.
A trusted edge can sign a short-lived assertion instead of forwarding a
bare IP:

1. A new capable Agent sends a fresh, strict, unpredictable connection nonce
   with its existing authenticated WSS upgrade. No address is accepted from
   this nonce or from another caller-provided field.
2. An explicitly trusted ingress obtains the connection address from its
   own verified transport/platform boundary. It strips any incoming
   address-assertion header. With a dedicated ingress signing key it signs
   a canonical versioned assertion containing the exact Cloud audience,
   method/path, canonical observed IP, connection nonce, digest of the
   already-present device credential, unique assertion ID, issued instant
   and short expiry. Never include a raw device token or other credential in
   the assertion, logs or diagnostics.
3. Cloud independently authenticates the device as now; it accepts an
   assertion only from an explicitly pinned ingress public key, only with
   the exact audience/request/credential digest/nonce, freshness and
   single-use ID. Expired, mismatched, replayed, unknown-key or malformed
   assertions fail closed. Replay bookkeeping is bounded by the short
   validity period and actual resource pressure.
4. Only after the existing durable native authorization and exact ReadyAck
   completes does Cloud attach the verified address to that generation.
   It does not reuse assertions after reconnect or for another device,
   client, account, transfer, or generation. Public direct still requires
   both exact current peer addresses and local source binding; every
   native listener validates the actual peer and the ephemeral TLS
   certificate/one-use secret and device/transfer identity.
5. Without this independently configured trust relationship, public direct
   remains disabled on that ingress. There is no need for a user-facing
   setting. Ingress key rotation/revocation can disable its assertions
   without re-pairing devices or weakening ordinary relay authentication.

Deployment would require separate authorization and an isolated named TLS
staging test of the actual chosen edge/tunnel path: signed valid observations,
forged headers, wrong credential/nonce/audience, expiry and replay, key
revocation, real globally assigned source and exact destination, NAT egress
mismatch, and confirmed relay fallback. A public egress IP does not prove
inbound reachability. No production ingress configuration, public listener,
or signing key was created by this change.
