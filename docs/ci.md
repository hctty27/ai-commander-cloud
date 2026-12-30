# Cloud validation and independent releases

The PR workflows are the baseline check. Pure dashboard source, generated
dashboard assets, and dashboard fixture changes run the frontend reproducibility
build and both real browser engines. Backend, protocol, dependency, workflow
and unknown changes run the full Cloud backend/SQLite/PostgreSQL/native
integration suite as well.

A normal merge to main can reuse successful PR jobs only when Git confirms
the exact source tree equals the second parent, the PR was based on the
first parent, and GitHub confirms a merged same-repository PR and successful
latest exact-head runs and named jobs, with a successful checkout-tree attestation in both plan jobs. Missing evidence, direct pushes,
different tree contents, or workflow/policy changes always fall back to
tests. Explicit manual CI runs always run the full suite.

A stable Cloud tag repeats any baseline check that did not actually succeed
on the identical PR tree. In particular, a UI-only PR does not skip the
untested backend gate for the formal release. Every tag still runs all five
real signed-update compatibility scenarios, builds and verifies the musl
package, constructs and tests its image, uses the Cloud signing key, publishes
immutable artifacts, and mirrors the signed archive to R2. These release
gates are not reused. No Agent release is triggered.

Both browser workflows use the official version-and-platform-digest-pinned
Playwright Python image with browser system dependencies already installed.
The separately retained frontend CI job builds and verifies the checked-in
assets once, so the browser integration job does not rebuild them. Browser
tests still run with both Chromium and WebKit at desktop and mobile sizes.
