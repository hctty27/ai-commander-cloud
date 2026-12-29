# Cloud v0.4.1

Separate live remote call capacity from retained completed results. Tenant mode supports up to 512 pending/executing calls per account (8,192 across the relay) and separately retains up to 512 finished results for each account. Completion expires older results for that account where necessary, preferring deferred results. Even unread results can expire when the account fills its history; fetching is non-consuming. Restart interrupts unfinished calls without replay. These are capacity and retention limits, not usage or billing quotas.

Account-scoped result reads preserve device grant and revocation checks. File transfer, device groups, signed Agent channels and existing Agent compatibility remain unchanged. Cloud release is independent from Agent and production deployment.
