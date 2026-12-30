# Named HTTPS private proxy listener

The ordinary preview/TLS listener and named fixture still bind literal
loopback. The named production candidate can explicitly opt into a private
IPv4 origin listener behind an operator-managed reverse proxy or tunnel:

- `AIC_NAMED_HTTPS_MODE=production-candidate`
- `AIC_NAMED_PRIVATE_PROXY=1`
- Do **not** set `AIC_NAMED_LOOPBACK_PROXY` at the same time.
- Pass `0.0.0.0:8765` (substitute the intended nonzero port) to discover
  the unique active, assigned RFC1918 IPv4 address at startup. This is an
  automatic-selection request, not a wildcard bind. If no private address or
  multiple distinct private addresses exist, startup fails with a clear error.
  Alternatively pass the exact RFC1918 IPv4 address as before. The actual
  listener never binds a wildcard, loopback, public, or IPv6 address.
- Keep the existing canonical public HTTPS OIDC issuer/resource URLs,
  Google OIDC credentials, exact verified owner and introspection
  credentials, and separate private persistent databases.
- Keep both the existing TLS certificate and private key configured.
  TLS/WSS is mandatory on the private origin too; there is no plaintext
  fallback or certificate-verification bypass.

For a single shared Docker network, let Docker assign the container address
and use its service or container name. For example:

```yaml
services:
  relay:
    container_name: ai-commander
    command: ["0.0.0.0:8765", "/data/relay.sqlite"]
    networks:
      - my-network
networks:
  my-network:
    external: true
```

Keep your existing image, environment, user and volumes. Do not publish the
server port on the host. Route the reverse proxy to
`https://ai-commander:8765`, with the
configured public DNS certificate name used for SNI/certificate verification
and the existing public Host authority supplied. Keep certificate validation
enabled. An untrusted network peer must not be treated as owner merely because
it connects on the private network; all existing OAuth, Host, TLS, CIMD
and owner checks still apply.

An RFC1918 listener is not a firewall: its private network must remain
operator-controlled. The opt-in does not itself create/change Docker
networks, DNS, tunnel routes, published ports or proxy ACLs. Public ingress,
if enabled by the operator, still goes through the existing named HTTPS
authorization scheme.

The persistent database identity binding does not include listener/proxy
selection and is unchanged: mode, exact origin, provider, verified owner and
OIDC client remain the binding. This change does not migrate or reset
credentials, devices, grants or databases. Preserve those values and paths
when changing only the listener. Legacy loopback-proxy mode remains supported
with exactly its previous listener boundary.

The existing named fixture and test-bearer preview cannot select this private
listener. Unit tests check automatic private address selection, ambiguous or
missing private addresses, exact RFC1918 range boundaries, forbidden families
and port zero. Synthetic startup checks in `tests/oidc_login.py` reject
invalid combinations, disabled/invalid TLS and test/fixture credentials;
the valid private-address/canonical HTTPS port-mismatch combination advances
only to the existing exact issuer/resource and owner/credential validation.
These guards are tested without contacting a live OIDC provider or binding a
non-loopback address. Real production deployment requires separate verification
of the private interface, proxy TLS, origin Host, OAuth and WSS.
