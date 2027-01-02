#!/usr/bin/env bash
set -euo pipefail

# Only the separately named release-profile job may skip duplicate debug Rust
# broker unit fixtures. Its actual HTTPS/HAProxy/native checks still run below.
release_native=false
signed_web_update=false
connection_plane=false
case "${1:-}" in
  "") test "$#" -eq 0 ;;
  --connection-plane)
    test "$#" -eq 1
    connection_plane=true
    test -n "${AIC_TEST_PG_CONTAINER:-}"
    case "${AIC_TEST_CLUSTER_PG_URL##*/}" in
      aic_cluster_plane|aic_cluster_plane_single|aic_cluster_handoff|aic_cluster_legacy_plane|aic_cluster_plane_dynamic) ;;
      *) echo "split fixture requires a disposable plane database" >&2; exit 2 ;;
    esac
    ;;
  --signed-web-update)
    test "$#" -eq 1
    signed_web_update=true
    export AIC_TEST_CLUSTER_WEB_UPDATE=1
    ;;
  --release-native-fixture)
    test "$#" -eq 1
    release_native=true
    test -n "${AIC_TEST_CLOUD_BIN_DIR:-}"
    test -x "$AIC_TEST_CLOUD_BIN_DIR/server"
    test -x "${AIC_SHARED_AGENT_BIN:?release fixture requires exact native binary}"
    test -x "${AIC_FILE_TRANSFER_AGENT:?release fixture requires exact transfer binary}"
    test -x "${AIC_VERSIONED_AGENT_BIN:?release fixture requires signed v0.5.2 Agent}"
    test -x "${AIC_SHARED_CURRENT_AGENT_BIN:?release fixture requires signed v0.5.1 Agent}"
    # The isolated network namespace passes only explicitly allowed AIC_TEST_*
    # fixture values, so use the fixture namespace and require the actual matrix.
    export AIC_TEST_VERSIONED_DEVICE_MATRIX=1
    export AIC_TEST_VERSIONED_AGENT_BIN="$AIC_VERSIONED_AGENT_BIN"
    export AIC_TEST_CURRENT_VERSIONED_AGENT_BIN="$AIC_SHARED_CURRENT_AGENT_BIN"
    ;;
  *) echo "Unknown broker fixture argument" >&2; exit 2 ;;
esac
fixture=$(mktemp -d)
cid=
cleanup() {
  if [[ -n "$cid" ]]; then docker rm -f "$cid" >/dev/null 2>&1 || true; fi
  rm -rf "$fixture"
}
trap cleanup EXIT
# Synthetic localhost CA and server certificate, no production secrets.
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$fixture/ca.key" -out "$fixture/ca.crt" \
  -days 1 -subj '/CN=AI Commander disposable broker CA' >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout "$fixture/server.key" -out "$fixture/server.csr" \
  -subj '/CN=localhost' >/dev/null 2>&1
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$fixture/extensions"
openssl x509 -req -in "$fixture/server.csr" -CA "$fixture/ca.crt" -CAkey "$fixture/ca.key" \
  -CAcreateserial -out "$fixture/server.crt" -days 1 -extfile "$fixture/extensions" >/dev/null 2>&1
cat > "$fixture/nats.conf" <<'CONF'
port: 4222
max_payload: 4194304
tls { cert_file: "/fixture/server.crt", key_file: "/fixture/server.key", timeout: 3 }
authorization {
  users: [
    { user: "aicfixture", password: "disposable-only-not-production",
      permissions: {
        publish: ["aic.cluster.v1.node.*", "aic.cluster.v1.call.*", "aic.cluster.v1.http.*", "_INBOX.>"],
        subscribe: ["aic.cluster.v1.node.*", "aic.cluster.v1.call.*", "aic.cluster.v1.http.*", "_INBOX.>"]
      }
    }
  ]
}
CONF
cid="$(docker run -d --rm --user "$(id -u):$(id -g)" -p 127.0.0.1::4222 \
  -v "$fixture:/fixture:ro" nats:2.12-alpine -c /fixture/nats.conf)"
port="$(docker port "$cid" 4222/tcp | awk -F: 'NR==1 {print $NF}')"
test "$port" -gt 0
for i in $(seq 1 30); do
  if python3 -c "import socket; socket.create_connection(('127.0.0.1', $port),1).close()" 2>/dev/null; then break; fi
  sleep 1
done
export AIC_TEST_NATS_ENDPOINT="tls://127.0.0.1:$port"
export AIC_TEST_NATS_USER="aicfixture"
export AIC_TEST_NATS_PASSWORD="disposable-only-not-production"
export AIC_TEST_NATS_CA="$fixture/ca.crt"
# Only the same-run debug CI shard opts into its verified, already-built
# libtest harness. Standalone, compatibility and release-profile invocation
# keep their previous named cargo-test invocations.
run_debug_fixture() {
  if [[ "${CI_AIC_DEBUG_LIBTEST:-}" == 1 ]]; then
    python3 .github/scripts/ci_debug_libtest.py run "$1"
  else
    cargo test --locked --lib "$1" -- --ignored --exact --nocapture
  fi
}
if ! "$release_native" && ! "$signed_web_update" && ! "$connection_plane" && ! run_debug_fixture storage::cluster::broker::tests::authenticated_broker_exact_peer; then
  docker logs "$cid" 2>&1
  exit 1
fi
if ! "$release_native" && ! "$signed_web_update" && ! "$connection_plane" && ! run_debug_fixture storage::cluster::runtime::tests::actual_nodes_drain_and_handoff_device_route; then
  docker logs "$cid" 2>&1
  exit 1
fi

# Exercise the complete named HTTPS ingress on two disposable Cloud
# processes, shared PostgreSQL, authenticated TLS NATS and a real native Agent.
export AIC_TEST_CLUSTER_ROUTE=1 AIC_TEST_CLUSTER_GATEWAY=1 AIC_TEST_SHARED_SPACE=1 AIC_TEST_SHARED_CLUSTER=1 AIC_TEST_SHARED_HTTP=1
export AIC_SHARED_AGENT_BIN="${AIC_SHARED_AGENT_BIN:-$PWD/target/debug/shared-space-agent}" AIC_FILE_TRANSFER_AGENT="${AIC_FILE_TRANSFER_AGENT:-$PWD/target/debug/file-transfer-agent}"
if "$connection_plane"; then
  # Separate named test proof; keep legacy rolling fixture failures from
  # masking the split-plane result. Both paths still use actual TLS/NATS.
  AIC_TEST_CONNECTION_PLANE=1 AIC_TEST_CONNECTION_PLANE_NODES="${AIC_TEST_CONNECTION_PLANE_NODES:-2}" python3 tests/tenant_account_http.py
elif "$signed_web_update"; then
  python3 tests/tenant_account_http.py
elif "$release_native"; then
  python3 .github/scripts/stage_test_old_cloud.py "$fixture/old-cloud"
  # The complete rolling scenario retains authorized result leases. Do not
  # clear them or weaken rollback fencing to let an obsolete node start.
  # Run the real signed-old interoperability matrix in a second fresh,
  # explicitly isolated database, skipping already-tested rolling/attachment
  # branches; preserve the original mixed-mode sharing and transfer proofs.
  test "${AIC_TEST_CLUSTER_PG_URL##*/}" = aic_cluster_http
  bash .github/scripts/test_shared_attachment_routed.sh python3 tests/tenant_account_http.py
  AIC_TEST_CLUSTER_PG_URL="${AIC_TEST_CLUSTER_PG_URL%/aic_cluster_http}/aic_cluster_http_mixed" \
    AIC_TEST_CLUSTER_MIXED_OLD_ONLY=1 AIC_TEST_OLD_CLOUD_BIN="$fixture/old-cloud" \
    bash .github/scripts/test_shared_attachment_routed.sh python3 tests/tenant_account_http.py
else
  AIC_TEST_FORWARD_FAULTS=1 python3 tests/tenant_account_http.py
  if [ -n "${AIC_TEST_ABUSE_PG_URL:-}" ]; then
    test "${AIC_TEST_ABUSE_PG_URL##*/}" = aic_cluster_abuse
    AIC_TEST_ABUSE_ONLY=1 AIC_TEST_CLUSTER_PG_URL="$AIC_TEST_ABUSE_PG_URL" python3 tests/tenant_account_http.py
  fi
fi
