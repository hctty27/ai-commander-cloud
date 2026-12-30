# Dashboard frontend

The Rust relay continues to serve the committed `web/index.html`, `web/dashboard.js` and `web/dashboard.css` at their existing URLs. It does not need Node.js, npm, a CDN or a frontend server. Frontend development uses Node.js 24+, the package-lock.json and exact dependency versions. From this directory:

    npm ci --ignore-scripts
    npm run build

Vite regenerates the two static assets; the Node build also emits deterministic gzip/Brotli variants and representation ETags in `../web`; commit the source and matching output together. The browser downloads only its negotiated representation. Rust embeds precompressed bytes; no compressor or Node process runs on the server. The main/PR frontend build CI verifies regeneration. Existing browser CI exercises actual generated pages; only the development proof measures controlled mobile transfer and timing. The dashboard uses Vue 3, TypeScript, Vite and tree-shaken Reka UI accessibility primitives. Desktop and mobile console views are independently composed; shared state, session transport, semantic components and CSS design tokens keep features and data consistent. The single console root replaces the old hybrid mounts. Private dashboard GETs opt into exact cookie/CSRF binding, while older headerless clients remain compatible; cross-tab session events contain no credentials. Pairing keeps the existing explicit device-local OS-account consent and exact server offer. All asynchronous operations use the actual backend state; the UI does not invent device availability or completed updates. No separate Node/Agent production runtime is needed.


## Independent Web artifact (v0.5.0 candidate)

The embedded deployment is unchanged. To build a separately deployable static
dashboard from the same sources:

    npm ci --ignore-scripts
    npm run build
    node scripts/package-static.mjs /absolute/empty/output-directory

This emits an HTML entry point, four full-SHA256 named assets, integrity hashes,
an exact manifest, and exact-path Cloudflare-style response headers. The entry
point is no-store; immutable assets can be cached for one year. Hosting must
route only the root HTML and the listed immutable assets to the static origin;
`/assets/dashboard-config.js` **must** be forwarded, uncached, to the Cloud
backend with the same public origin. All API, MCP, WebSocket, sign-in and OAuth
routes remain on that backend. The config script contains only validated
release/repository settings and a regional-language hint, not credentials.

The static package can be validated and deployed separately from the Cloud
image. Retain older hashed assets for previously opened pages during rolling
updates. Deploy the compatible backend configuration route before activating
the static package. CI builds reproducible candidate artifacts and exercises
the actual package in Chromium/WebKit. Formal signed Web tag publication and
deployment/rollback orchestration are separate release gates; a candidate
artifact is not a published or deployed Web release.

### Independent signed release

A `web-vMAJOR.MINOR.PATCH` tag on main must match `frontend/web.version`.
The existing release workflow builds only Web, verifies the exact artifact
in Chromium and WebKit, and publishes the reproducible static archive and
domain-separated Ed25519 manifest signed with the Cloud publisher key.
It does not build Cloud binaries, restart the Cloud service, or release
an Agent. Deployment is separate and should retain the previous immutable
assets until the new index has been validated and rollback is confirmed.
