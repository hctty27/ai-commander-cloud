# AI Commander Cloud

Cloud contains the relay, account authentication, OAuth/OIDC, dashboard and immutable released installer snapshots. It does not link the device runtime. The separately maintained public wire and tool catalog is in the [Agent repository](https://github.com/hctty27/ai-commander/tree/main/agent/protocol), pinned by exact Git commit and lockfile.

Build and test in this directory:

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
