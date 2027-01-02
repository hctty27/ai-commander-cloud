# Public ChatGPT / Codex listing preparation — draft only

This directory is deliberately not a release or a ready-to-submit package. The operator selected **individual developer**; the verified legal identity, public support contact and policy details are unresolved. No personal email, identity document, account password, OAuth secret, private plugin binding, review account, payment or API token belongs in this repository.

## Preview the proposed public documents

The six localized HTML fragments are rendered by an independent Rust/Axum **example** using the existing Cloud brand SVG and theme initialization. It is not part of the regular server router, binary release, container or Web update channel. Use a local development checkout:

```sh
cargo run --locked --example public_listing_preview -- 127.0.0.1:8769
```

Open:

- http://127.0.0.1:8769/privacy?lang=en
- http://127.0.0.1:8769/terms?lang=zh-CN
- http://127.0.0.1:8769/support?lang=en

Each standard URL works without login **on this local preview only**. Language navigation uses fixed links, no arbitrary user content is reflected, and pages show a draft announcement and no-index metadata. The example rejects non-loopback listeners and is disabled in release builds. No production policy routes or dashboard links are registered. Do not put this preview behind a public proxy.

A future final implementation, after the operator confirms the facts and approves publication, must register the three real routes on the existing named HTTPS router, link them from the sign-in/product page, remove draft markers only when the policy documents are actually complete, and verify public access and contents. Until then the live /privacy, /terms and /support URLs remain unverified/nonexistent and must not be used in a public listing.

## Candidate package

`draft-plugin.json` and `draft-mcp.json` are the editable source for a portable Agent Plugins package. They use actual currently known public HTTPS discovery for the existing general-purpose MCP. This is not proof that the server is eligible for public review. If OpenAI requires a narrower public integration, replace its URL and OAuth settings only after that integration is implemented, scoped independently and tested. Never give a public connector access to unreviewed functions by undocumented routing.

The test builds `ai-commander-public-DRAFT-not-ready.zip` containing these manifests and a square 512×512 PNG rasterization of the existing brand SVG. The ZIP intentionally omits fields whose actual values are not yet confirmed. The five positive and three negative cases are **draft expectations, not executed public review tests**. Update the actual tool inventory, copy, cases and demo once the reviewed scope is known. The inert package version is a proposed independent semantic version, not a Cloud or Agent release claim.

### Remaining values and review steps

- Individual verification in https://platform.openai.com/settings/organization/general is performed personally by the publisher. The directory can display the chosen verified identity's legal name separately from the product brand.
- Confirm website, working support channel and private privacy/security contact; legally appropriate publisher identity, scope, countries, effective dates, applicable obligations, data controller/contact and policies. The proposed GitHub public Issues should be explicitly selected; never post private/sensitive information there.
- Confirm the **actual** identity and email providers, infrastructure/storage and data regions, recipients, logs, backup rotation, retention and account-data request/deletion procedure. Draft texts rely on released source and flag unverified data operation facts. Do not present the v0.6.0 planned seven-day retention or device memory as deployed functionality.
- Confirm existing commerce facts. A public ChatGPT plugin cannot sell/upsell a digital subscription or directly link checkout; do not invent required commerce declarations.
- A final ZIP needs four verified public site, support, privacy and terms URLs, verified publisher metadata, final tool inventory and accurate localized listing, supported countries/commerce declarations, release notes and an actual accessible recording. Demo credentials go only in the private reviewer access fields. This source does not contain credentials or a production review account.
- Portal https://platform.openai.com/plugins — upload final ZIP, use exact publisher and organization/project, satisfy requested domain verification challenge, connect OAuth, inspect Scan Tools metadata, correct findings and verify all user-facing behavior; after the authorized publisher confirms attestations, submit for review. Only after approval may it be published.

## Specialized review and constraints

OpenAI's official guide says local execution or arbitrary access to local files may need product-specific review. Request guidance first and disclose the general-purpose tool's existing OS-user and optional explicit Linux root privileges honestly. Current `/mcp` remains unchanged in this branch. If a reduced public scope is required, it must be genuinely enforced for all public users in the server and Agent using independent grants, exact API allowlists and reviewed operation semantics (never a review-only filter or another generic executor). An old or incompatible Agent is not a reason to fall back to an unreviewed capability.

Current review gaps include scopes and verified email/UserInfo for enterprise domain restriction where needed; potentially destructive operation confirmation; sensitive data boundaries; tool annotations for stateful reads/cancellations and download requests; and not returning temporary transfer authentication secrets to model-visible fields. No code in this documentation/preview branch widens privileges or purports to fix those issues.

Use a separate non-production demo environment with synthetic data, devices Review Linux and Review Windows, non-root/standard accounts and an unshared independent control account. No existing customer devices, credentials or real files. Pre-paired approved fixtures should let reviewers directly sign in without being asked to create a real account or access someone else's MFA. Before submission, actually run every supported case in the intended ChatGPT/Codex surfaces, record an accessible real screen walkthrough, test revocations, cross-account denial, unknown outcomes, confirmation and data boundaries. Cases involving terminal or file scopes must not run publicly if the final review excludes those scopes.

Official references:
- https://developers.openai.com/plugins/deploy/submission
- https://developers.openai.com/plugins/deploy/app-review
- https://developers.openai.com/plugins/plugin-guidelines
- https://developers.openai.com/plugins/build/auth
- https://developers.openai.com/plugins/guides/submit-claude-plugin
- https://help.openai.com/en/articles/6614161-how-can-i-contact-support

No portal upload, submission, approval or publication is performed by this branch.
