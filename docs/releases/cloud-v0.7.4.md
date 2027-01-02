# Cloud v0.7.4

Cloud-only maintenance release following v0.7.3.

- Test normal migration and true revocation separately against a signed legacy Agent; preserve device credentials, connection ownership and explicit revocation behavior.
- Wait for transient contention on the existing exclusive PostgreSQL cluster startup advisory lock for a bounded period instead of failing immediately; preserve the lock and fail closed on database errors.
- Serve public PNG and ICO brand assets and advertise the configured same-origin HTTPS PNG in MCP metadata for improved client icon compatibility. Client-side display remains platform-dependent.
- No Agent release, runtime grant or protocol change, or database migration. Roll business nodes independently; deploy connection nodes with normal drain and health checks when needed.
