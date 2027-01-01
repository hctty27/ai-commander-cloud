# Cloud v0.7.3

Cloud-only maintenance release following v0.7.2.

- Restore first-time device verification in clustered deployments after owner approval, preserving the existing pending-grant checks and separate runtime activation.
- Add regression coverage for signed Linux v0.6.0 and development Agents, verifying unchanged pairing receipts, offline status before activation, normal resume and subsequent MCP access.
- No Agent or Web release, protocol change or database migration is needed. Deployment remains a separate operator action.
