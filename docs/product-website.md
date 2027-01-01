# Product website preview

The public product website candidate lives separately in `web/product/`,
independent of the authenticated dashboard bundle and its signed hot-update
channel. The preview uses `GET /product` with separate same-origin CSS and JS
and the established product icon. `/` still serves the existing console;
MCP, OAuth, installers, APIs and release routes remain unchanged.
No new analytics, external script, network dependency, cookie, billing
flow, legal page, public-directory listing or persistent server storage is added.

This is a review candidate, not a released version or a production redirect.
Future changes to the public entry point and any published customer/legal
materials need independent review. The Agent is the open-source product
boundary; the separate Cloud service is not marketed as open source or
offered as a supported self-hosted product. Android is not advertised as
available.

Claims are based on the actual current code, published platform scope, and
the device memory, shared spaces, file transfer and pairing documentation
in this repository. Direct transfer is conditional. Examples are illustrative
and are not live device records. The comparison uses the official
[Desktop Commander help](https://desktopcommander.app/help/getting-started/what-is-desktop-commander)
and [official remote-device README](https://github.com/wonderwhy-er/DesktopCommanderMCP/blob/main/src/remote-device/README.md)
plus [installation README](https://github.com/wonderwhy-er/DesktopCommanderMCP/blob/main/scripts/remote/README.md).
It does not make performance superiority or unsupported feature-absence claims.

The route test exercises the real relay. The screenshot matrix uses the
checked-in public page, strict CSP and a synthetic same-origin HTTPS browser
fixture; it has no account or live device access. CI captures both Chromium
and WebKit at 1440, 390 and 320 CSS pixels in English and Simplified Chinese.


## Verified older Linux evidence

The current Agent documentation at 85f6bb411f1bbf0ec5d25889b29b08257b10bdca
states that no Node.js, npm, Python or Rust toolchain is required on target;
its published Linux build is statically linked x86_64 musl. The separate
[historical actual legacy CI job](https://github.com/hctty27/ai-commander/actions/runs/52068519086/job/160998854537)
completed successfully and reports the exact guest kernel
`3.10.0-1160.el7.x86_64` and `AIC_LEGACY_VM_PASS` twice. The page links that
evidence and does not promise that every old distribution, hardware or later
release has been tested or that legacy system security is maintained by the Agent.
The product demo is local, interactive and explicitly illustrative; it does
not execute any real command. Motion is optional, CSS transform/opacity only,
and suppressed under reduced-motion preference. No additional runtime or network
dependency is introduced.


## Compact visual revision

The third revision intentionally reduces visible product marketing to a centered
headline, compact three-device interactive example, three short capabilities,
one compatibility band, a three-step connection guide and a short factual
selection comparison. It does not remove any existing console functionality.
No extra animation framework or auto-playing content is added.


The fourth visual revision keeps V3's exact content structure and uses a
monochrome palette: neutral structural surfaces, icons, labels and terminal
status; one restrained violet token for primary calls to action and the
short flow animation. The original brand SVG remains unchanged. The browser
fixture also enforces that no additional chromatic CSS literal is introduced.
