# AI Commander Cloud

Independent public Rust Cloud relay, OAuth/OIDC, account and device management, dashboard, and signed Agent release distribution.

- **Agent / shared protocol:** [hctty27/ai-commander](https://github.com/hctty27/ai-commander) (Linux and Windows; local MCP works without Cloud).
- **Cloud:** this repository. The runtime uses the exact public Agent protocol revision recorded in `cloud/Cargo.toml` and `cloud/Cargo.lock`; the Agent binary is not a dependency.

Start with [Cloud development](cloud/README.md), [database configuration](cloud/docs/database.md), [independent releases and deployment](cloud/docs/component-releases.md), and [device pairing help](cloud/docs/help/pair-device.md).

This is a source-only split of [AI Commander at 779a588b2c04f54b735b7648496e496e3f3c6d6a](https://github.com/hctty27/ai-commander/tree/779a588b2c04f54b735b7648496e496e3f3c6d6a/cloud), starting with the already published Cloud v0.3.10. Old releases and history remain in the Agent repository. The original MIT license and tracked Cloud source are preserved; environment files, runtime databases, signing secrets, mail credentials and deployed configurations were not imported.
