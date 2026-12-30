# Independent Cloud and Agent releases

AI Commander uses two public repositories and three separately versioned stable release streams. Cloud belongs here; the Linux and Windows Agent releases belong to [hctty27/ai-commander](https://github.com/hctty27/ai-commander).

| Component | Version source | Tag | Published output |
| --- | --- | --- | --- |
| Cloud | `release.version` | `cloud-vX.Y.Z` | Server tarball, signed Cloud manifest, GHCR image `cloud-vX.Y.Z` |
| Linux Agent | `agent/releases/linux.version` | `linux-agent-vX.Y.Z` | Linux Agent tarball, signed single-platform manifest, installer channel |
| Windows Agent | `agent/releases/windows.version` | `windows-agent-vX.Y.Z` | Windows Agent zip, signed single-platform manifest, installer channel |

Increment **only the desired component version** on main. Run the corresponding
component release rehearsal, then push only its matching tag. The version printed
by the binary and its package metadata is the selected component version; the
Cargo/protocol package versions describe shared implementation dependencies and
do not force version bumps across streams. Each repository validates its own crate names and lockfiles, with Cloud
using a pinned public Git revision of the shared protocol,
and verifies exact build artifacts before signing/publishing. Shared protocol
changes still exercise all impacted CI jobs, and component scope never removes
the real cross-version relay compatibility checks. Do not change permissions or
the existing wire contract when changing release versions.

The last combined release (`v0.3.9`) remains an immutable compatibility baseline.
The Cloud component image bundles this exact, signature-verified historical
channel; Cloud-only releases do not rebuild or republish either Agent. Each
component tag is stable and advances its own history, independent of the other
tags. GitHub's generic "latest" badge is deliberately not used as the component
update authority. GitHub Releases are canonical; R2 mirrors validated immutable
files only. The edge Worker gates each package/installer with the **matching**
current live `/install/linux-release.json`, `/install/windows-release.json`, or
`/install/cloud-release.json` endpoint. Deploy the revised Worker alongside the
first split Cloud version if using R2. Self-hosted Cloud may serve verified Agent
packages directly without R2.

## Activating a new Agent release without a Cloud release

Publishing does not update existing devices or change a running Cloud by itself.
After verifying its release, download only the chosen platform's
`component-channel.tar.gz` from its GitHub release. On the Cloud host, use the
trusted checkout of this release tooling to activate:

```sh
mkdir -p /path/to/cloud-data/release-components
python3 .github/scripts/activate_agent.py activate \
  --platform linux --version v0.3.10 \
  --bundle /path/to/linux/component-channel.tar.gz \
  --root /path/to/cloud-data/release-components
```

Use `--platform windows` and the Windows release for Windows. The Cloud
container needs read access to the directory, which defaults inside the container
to `/data/release-components` (override via `AIC_COMPONENT_RELEASE_ROOT`).
The command verifies the publisher key, signature, platform, version, archive,
every file and size bound; it creates immutable versioned files and atomically
sets only that platform's active pointer. It refuses to overwrite different
bytes or activate a lower version. A Cloud relay supporting hot channels observes
each pointer every two seconds, validates the complete signed component before
swapping its immutable snapshot, and refreshes authenticated update offers on
the next dashboard request without reconnecting the device. No Cloud restart,
tag or image is needed. Older relay binaries still require a restart after
activation. The other platform, paired identities and already accepted updates
remain unchanged. The current and historical signed component installer paths
stay usable. A missing, malformed, invalid or lowered pointer suspends new web
offers for that platform and retains the last verified installer snapshot; the
relay logs the transition. Restore the valid pointer atomically to resume.
A running relay rejects rollback and replacement bytes at the same version;
on a fresh process the trusted operator's active pointer determines startup,
so use the activation utility rather than editing/deleting pointers by hand.
Set the component root before starting a relay without a unified bundle.

Current installation commands do not change. Configuration, pairing, and
approved local execution authority remain untouched by selecting a release.
Existing Agents through v0.3.9 keep using the original unified signed web
manifest; they cannot consume two different version envelopes from its one
fixed URL. Once an independent release is activated, the dashboard indicates
a **one-time local update** for legacy Agents: Linux `ai-commander update`,
Windows tray "Check for updates", or the existing one-line installation
script. Local update uses the platform-specific current installer metadata.
After that first component-version update, Agents fetch the exact signed
`/install/<version>/manifest/<platform>` and ordinary web-based updates work
again, independently for each OS. No false shared-version web offer is generated.
An installed release never lowers its durable anti-rollback sequence. The
30-day signed live-offer validity does not expire already signed immutable
installer bytes.

For subsequent Linux releases, include the exact previously published Linux
binary hashes in the native stopped-upgrade allowlist (as with unified versions).
Missing historical pins cause release validation to fail rather than generating
a wrapper the native installer would reject.

Cloud deployment and Agent activation are intentionally separate operator
actions. Updating the public Cloud tag does not alter Agent release pointers;
activating an Agent package does not replace the Cloud binary/image.

## Publishing this repository

The imported v0.3.10 release is not re-issued. Advance only `release.version`
and open a PR. The normal Cloud CI builds only Cloud and downloads pinned public
Agent binaries for SQLite/PostgreSQL, OAuth and real WSS/MCP integration.
The browser workflow checks Chromium and WebKit. The manually dispatched
Cloud release rehearsal additionally compiles a disposable exact Agent source
pin with an ephemeral signing key for the real legacy and component-update
fixtures. The product Agent is never built or republished by Cloud release.

A `cloud-vX.Y.Z` tag on main with a version newer than v0.3.10 runs the
complete checks, packages the static Cloud server, verifies the historical
v0.3.9 Agent release channel from the original public repository by exact SHA,
and builds a non-root container. After HTTP checks and signature validation,
it publishes `ghcr.io/hctty27/ai-commander-cloud:cloud-vX.Y.Z`, the pinned image
digest, Cloud-only signed manifest, server archive and checksums.

Required GitHub configuration for production release (not ordinary CI):

- Actions secret `AIC_CLOUD_RELEASE_SIGNING_KEY_PEM`: a newly provisioned Ed25519
  key dedicated to Cloud metadata (do not copy the Agent private signing key).
- Actions variable `AIC_CLOUD_RELEASE_PUBLIC_KEY_HEX`: lowercase 64-character
  public key corresponding to that secret. Keep a trusted copy for operators.
- GitHub Actions must have write access to this repo's Releases and GHCR package.
  Set package visibility to public if anonymous deployment is desired.

Use a secure administrator key-generation environment; never commit the private
key, put it in an Actions variable, or send it in chat. The rehearsal uses an
ephemeral key and never publishes. Verify the signed Cloud manifest using the
trusted Cloud public key, then deploy the immutable image digest separately.
The Agent public trust anchor is unchanged; Cloud publication cannot sign
or activate an Agent release. Agent release R2 credentials stay in the Agent
repository. No Cloud release automatically edits the existing edge Worker,
starts production containers, or changes active component pointers. Existing
Cloudflare R2 Agent installer URLs and storage stay unchanged; Cloud archives
are published as GitHub release assets. To additionally mirror the Cloud
archive using the new independent prefix `cloud/vX.Y.Z/packages/<server archive>`, set `AIC_CLOUD_R2_ENABLED=true`
and `AIC_CLOUD_R2_ENDPOINT` (S3 HTTPS endpoint) and optionally
`AIC_CLOUD_R2_BUCKET` (default `ai-commander`) as repository variables. Create
a separate bucket-scoped credential in secrets `AIC_CLOUD_R2_ACCESS_KEY_ID`
and `AIC_CLOUD_R2_SECRET_ACCESS_KEY`. This optional job verifies the signed
Cloud release and performs create-only write/readback of exactly the Cloud
archive; no Agent assets or metadata are touched. Historical Cloud v0.3.10 and earlier objects stay in the original flat version paths; the writer refuses to republish these historical versions. Public `/install/vX.Y.Z/packages/...` URLs do not change. The compatible Worker permanently maps historical Cloud versions to their original keys and future Cloud versions to the new prefix only; a missing canonical key falls back to origin, never another layout. R2 remains disabled by default.

Runtime environment, PostgreSQL/SQLite data, Google OAuth and Resend credentials
remain on the deployment host only. Copy no existing production secrets into
this repository. `AIC_RELEASE_REPOSITORY` continues to point to the Agent release
repository; optional `AIC_CLOUD_REPOSITORY` selects the Cloud help documentation
repository for self-hosting (default: hctty27/ai-commander-cloud).

## Independent Web channel (Cloud v0.5 candidate)

A `web-vX.Y.Z` tag uses `frontend/web.version` independently of Cloud and
Agent releases. GitHub publishes a Web archive, signed manifest, detached
signature and checksums. When Cloud R2 mirroring is enabled, the optional
Web mirror writes only `web/vX.Y.Z/packages/<archive>`, the matching manifest,
signature and checksums under `web/vX.Y.Z/`; it never overwrites an existing
object or activates a release. The signed manifest declares the same-origin
Cloud API compatibility contract, currently **1**.

For a Cloud build that includes the Web watcher, configure a shared,
readable directory owned by root or the Cloud process UID (not writable by
group/other users) and the trusted Cloud Web public key:

```sh
AIC_WEB_RELEASE_ROOT=/data/web
AIC_WEB_RELEASE_PUBLIC_KEY_HEX=<trusted-ed25519-public-key-64-hex>
```

Use the identical mounted Web directory on the same-region nodes. The Cloud
container needs read access, not the signing key or R2 write credentials.
Extracting files or replacing the active pointer is an operator action.
Download the **four signed Web release files** to a private staging directory
and run the repository's Python 3.10+ / OpenSSL activation utility on the
host that owns the shared directory:

```sh
python3 scripts/activate-web.py activate --root /data/web \
  --public-key "$AIC_WEB_RELEASE_PUBLIC_KEY_HEX" --dist /path/to/web-release
python3 scripts/activate-web.py status --root /data/web \
  --public-key "$AIC_WEB_RELEASE_PUBLIC_KEY_HEX"
python3 scripts/activate-web.py rollback --root /data/web \
  --public-key "$AIC_WEB_RELEASE_PUBLIC_KEY_HEX"
```

The utility verifies the signed package, member hashes, compatibility and
immutable version identity, stages it without overwriting an old release,
then atomically switches `active.json`. Cloud validates the signed directory
independently and swaps the in-memory HTML/asset snapshot without restarting
its listener. The prior verified immutable asset generation remains available
for pages already open; rollback swaps the active and prior generations.
The HTML and same-origin configuration response are not cached; only exact
content-hashed assets are immutable-cacheable. Invalid or incompatible
activations retain the last verified dashboard (or the embedded fallback
before a first successful activation). Existing API, WebSocket, OAuth, MCP,
Agent and database endpoints are unchanged. No Web activation is performed
by a release workflow. This candidate does not imply the cluster release
gates have already passed.
