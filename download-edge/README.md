# AI Commander immutable release CDN

Use the existing private Standard APAC R2 bucket named `ai-commander` (or a dedicated private bucket for an independent deployment). Do not enable r2.dev or a public custom domain. Bind it to the Worker as `RELEASES`. The route remains `ai-commander.hcsi.cc/install/v*` (only exact stable-version paths, GET, no query). No DNS/Tunnel change is needed. Current aliases and signed metadata stay on Cloud.

## Component directories (new releases only)

Future independent release publishers write:

```text
ai-commander/
  agent/
    linux/
      vX.Y.Z/
        linux.sh
        packages/ai-commander-vX.Y.Z-linux-x86_64-agent.tar.gz
        ... signed private archival metadata
    windows/
      vX.Y.Z/
        windows.ps1
        windows-repair.ps1
        packages/ai-commander-vX.Y.Z-windows-x64-agent.zip
        ... signed private archival metadata
  cloud/
    vX.Y.Z/
      packages/ai-commander-vX.Y.Z-linux-x86_64-server.tar.gz
```

Existing historical keys of the form `vX.Y.Z/linux.sh`, `vX.Y.Z/windows.ps1`, `vX.Y.Z/packages/...` and private archival metadata are unchanged. Do not copy, migrate, delete or overwrite existing objects. The Worker maps each immutable public URL to exactly one layout: Linux through v0.3.10, Windows through v0.3.11 and Cloud through v0.3.10 always use the flat historical keys. Later versions use only their new component key. There is no cross-layout fallback, so a conflicting key cannot shadow previously published bytes. An invalid object, R2 error or absent canonical key falls back to Cloud. The live release gate remains component-specific, applies on every request and cache hit, and refuses future/rolled-back versions. Signed metadata and installer/Agent verification are unchanged. The public download paths stay `/install/vX.Y.Z/linux.sh`, `/install/vX.Y.Z/windows.ps1`, `/install/vX.Y.Z/packages/<archive>`; the prefixes are private storage layout only.

The Agent repository owns Linux and Windows release packages/installer mirror workflows. In this Cloud repository, optional `AIC_CLOUD_R2_ENABLED=true`, `AIC_CLOUD_R2_ENDPOINT=https://<account-id>.r2.cloudflarestorage.com` and `AIC_CLOUD_R2_BUCKET` (default `ai-commander`) are repository variables. Create dedicated bucket-scoped Object Read & Write credentials in Actions secrets `AIC_CLOUD_R2_ACCESS_KEY_ID` and `AIC_CLOUD_R2_SECRET_ACCESS_KEY`; never commit them. Cloud publish stays disabled for CI rehearsals. The canonical signed GitHub release is verified before a mirror, the only write is conditional create-only, and readback must match exact bytes and SHA metadata. Never replace a mismatched object. Cloud release verification uses the separate trusted Cloud public key; Agent release verification continues using the original Agent publisher key.

Deployment order: review and release the compatible Worker before enabling future prefix writes, then activate verified release channels normally. Disable/remove the Worker route to roll back to origin. Installation stays `curl -fsSL https://ai-commander.hcsi.cc/install/linux.sh | sh` / `irm https://ai-commander.hcsi.cc/install/windows.ps1 | iex`. Older signed scripts retain exact original bytes and URLs.

For independent self-hosting, configure the Agent release origin/public key during the Agent build and matching Cloud trusted protocol configuration, `AIC_RELEASE_REPOSITORY` for Agent release links and `AIC_CLOUD_REPOSITORY` for Cloud documentation. Use `RELEASE_HOST` only for the matching hostname and the private bucket binding.
