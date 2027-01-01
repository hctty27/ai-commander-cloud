# Product homepage preview

The public product homepage candidate lives in `web/product/`, independent
of the authenticated dashboard bundle and its signed hot-update channel.
The preview uses `GET /product` with separate same-origin CSS and JS and the
canonical product icon. `/` remains the console. MCP, OAuth, installers,
APIs and release routes are unchanged. It is a review candidate, not a
production redirect or a published release.

The editorial visual direction is a single responsive screen: product copy and
one console CTA alongside an illustrative AI-to-device operation on desktop;
a quiet vertical composition without the terminal vignette on phone. A small support rail immediately below
the hero aligns client compatibility and factual Agent/kernel proof with the
main composition; it is not a separately scrolled page or detached footer.
There is no section navigation, simulated application chrome, separate
comparison, or extra onboarding area. The device-side Agent is open source;
Cloud is a separate service, not marketed as a supported self-hosted product.
No Android availability or public-directory claim is made. CSS uses neutral
surfaces, canonical branding and a restrained transform/opacity animation.
The terminal is labeled as illustrative and never executes real commands.

## Verified older Linux evidence

The current Agent documentation at 85f6bb411f1bbf0ec5d25889b29b08257b10bdca
describes a native static x86_64 musl Linux build with no Node.js, npm, Python
or Rust toolchain required on target. The [historical actual legacy CI job](https://github.com/hctty27/ai-commander/actions/runs/52068519086/job/160998854537)
completed successfully and reports the exact guest kernel
`3.10.0-1160.el7.x86_64` and `AIC_LEGACY_VM_PASS` twice. The landing page
links the historical CentOS 7.9 / Linux 3.10.0 verification, without promising
certification of all old distributions, architectures or subsequent releases.

## Verification

The real relay route test ensures the independent preview does not change
the existing console. Browser tests serve only the checked-in same-origin
assets, with strict CSP, and capture both Chromium and WebKit at 1440×920,
390×844, and 320×667 CSS pixels in English and Simplified Chinese. Normal
viewports fit without vertical or horizontal scrolling. The body retains
normal document flow so unusually short, zoomed or accessibility-scaled
layouts may scroll rather than clipping the content.
