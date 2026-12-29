# AI Commander Cloud

Independent public Rust Cloud relay, OAuth/OIDC, account and device management, dashboard, and signed Agent release distribution.

- **Agent / shared protocol:** [hctty27/ai-commander](https://github.com/hctty27/ai-commander) (Linux and Windows; local MCP works without Cloud).
- **Cloud:** this repository. The runtime uses the exact public Agent protocol revision recorded in `Cargo.toml` and `Cargo.lock`; the Agent binary is not a dependency.

Start with [database configuration](docs/database.md), [independent releases and deployment](docs/component-releases.md), and [device pairing help](docs/help/pair-device.md).

This is a source-only split of [AI Commander at 779a588b2c04f54b735b7648496e496e3f3c6d6a](https://github.com/hctty27/ai-commander/tree/779a588b2c04f54b735b7648496e496e3f3c6d6a/cloud), starting with the already published Cloud v0.3.10. Old releases and history remain in the Agent repository. The original MIT license and tracked Cloud source are preserved; environment files, runtime databases, signing secrets, mail credentials and deployed configurations were not imported.

## Build and test at repository root

```sh
cargo build --locked --bins
cargo test --locked --lib
```

The native Agent builds independently in its own public repository. The Cloud's local installer release snapshots are byte-pinned published files, not mutable Agent candidates. Signed web updates verify the original Agent publisher key and independently activated platform channels.

Cloud-only account HTTP fixture: `python3 tests/tenant_account_http.py` (isolated synthetic TLS and mail). The optional full native integration fixture requires an independently built Agent executable staged into the test target, not a Cloud dependency.

### Dashboard language

A saved language choice takes priority. For a first visit, the dashboard uses the reverse proxy's `CF-IPCountry` hint. CN, HK, MO and TW select Chinese. Other recognized two-letter country codes select English. Without a usable hint, the first browser language selects Chinese or English. Only a manual selection is persisted. The application makes no IP geolocation request. The country hint has no role in access control.

Until a release includes all four verified installer variants, the copy buttons keep the existing published commands. The language selector cannot enable an unpublished installer.

Database backends and offline migration: [Database configuration](docs/database.md).

The previous `cloud/` directory layout is retained in Git history, not in the current checkout. Build provenance now records the complete root tree. The shared protocol uses its immutable historical Agent Git pin, which remains accessible even when the Agent repository moves its source to the root.
