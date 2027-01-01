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
