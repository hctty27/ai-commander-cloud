#!/usr/bin/env bash
set -euo pipefail
# GitHub-hosted synthetic fixture only. Both the real Cloud/MCP test process
# and provider have private network namespaces and no route to the Internet.
# Only existing disposable loopback PG/NATS ports can cross via private Unix
# sockets; there is no host network route/interface/hosts or CA modification.
test "${GITHUB_ACTIONS:-}" = true
test "$(id -u)" -ne 0
test "$#" -gt 0
fixture=$(mktemp -d)
chmod 700 "$fixture"
cloud=aic-at-cloud-$$
provider=aic-at-provider-$$
links=("at-c-$$" "at-p-$$")
test "${#links[0]}" -le 15
names=("$cloud" "$provider")
made=()
hosts=()
made_links=()
host_children=()
created_netns_parent=false
cleanup() {
  for child in "${host_children[@]}"; do kill "$child" 2>/dev/null || true; done
  for child in "${host_children[@]}"; do wait "$child" 2>/dev/null || true; done
  for n in "${made[@]}"; do sudo -n ip netns pids "$n" | xargs -r sudo -n kill -TERM || true; done
  for n in "${made[@]}"; do
    sudo -n ip netns pids "$n" | xargs -r sudo -n kill -KILL || true
    sudo -n ip netns del "$n" || true
  done
  for n in "${hosts[@]}"; do
    sudo -n rm -f "/etc/netns/$n/hosts"
    sudo -n rmdir "/etc/netns/$n" || true
  done
  if "$created_netns_parent"; then sudo -n rmdir /etc/netns || true; fi
  for link in "${made_links[@]}"; do
    if sudo -n ip link show "$link" >/dev/null 2>&1; then sudo -n ip link del "$link" || true; fi
  done
  rm -rf "$fixture"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
# Docker's host network is not this fixture's Cloud namespace. Stage the
# approved image bytes before network isolation, then execute HAProxy as the
# ordinary guest UID in the same namespace as the two real Cloud servers.
test -z "${AIC_TEST_GATEWAY_NATIVE_ROOT+x}"
gateway_native=
if [[ "${AIC_TEST_CLUSTER_GATEWAY:-}" == 1 ]]; then
  gateway_native="$fixture/haproxy-native"
  bash .github/scripts/stage_fixture_haproxy.sh "$gateway_native"
fi
test ! -L /etc/netns
if [[ ! -d /etc/netns ]]; then
  sudo -n mkdir /etc/netns
  created_netns_parent=true
fi
for n in "${names[@]}"; do
  ! sudo -n ip netns list | awk '{print $1}' | grep -Fxq "$n"
  test ! -e "/etc/netns/$n"
done
for link in "${links[@]}"; do ! sudo -n ip link show "$link" >/dev/null 2>&1; done
for n in "${names[@]}"; do
  sudo -n ip netns add "$n"
  made+=("$n")
  sudo -n ip -n "$n" link set lo up
  sudo -n mkdir "/etc/netns/$n"
  hosts+=("$n")
  cat <<EOF | sudo -n tee "/etc/netns/$n/hosts" >/dev/null
127.0.0.1 localhost
::1 localhost
127.0.1.1 $(hostname)
11.251.0.2 attachment-one.fixture.aic.example.net attachment-two.fixture.aic.example.net attachment-wrong-cert.fixture.aic.example.net attachment-mixed.fixture.aic.example.net
127.0.0.1 attachment-private.fixture.aic.example.net attachment-mixed.fixture.aic.example.net
EOF
done
sudo -n ip link add "${links[0]}" type veth peer name "${links[1]}"
made_links=("${links[@]}")
sudo -n ip link set "${links[0]}" netns "$cloud"
sudo -n ip link set "${links[1]}" netns "$provider"
sudo -n ip -n "$cloud" addr add 10.251.1.1/32 dev "${links[0]}"
sudo -n ip -n "$provider" addr add 11.251.0.2/32 dev "${links[1]}"
sudo -n ip -n "$cloud" link set "${links[0]}" up
sudo -n ip -n "$provider" link set "${links[1]}" up
sudo -n ip -n "$cloud" route add 11.251.0.2/32 dev "${links[0]}" src 10.251.1.1
sudo -n ip -n "$provider" route add 10.251.1.1/32 dev "${links[1]}" src 11.251.0.2
for n in "${names[@]}"; do
  test -z "$(sudo -n ip -n "$n" -4 route show default)"
  test -z "$(sudo -n ip -n "$n" -6 route show default)"
  ! sudo -n ip -n "$n" route get 8.8.8.8 >/dev/null 2>&1
done
for h in attachment-one attachment-two attachment-wrong-cert; do
  test "$(sudo -n ip netns exec "$cloud" getent ahostsv4 "$h.fixture.aic.example.net" | awk '{print $1}' | sort -u)" = 11.251.0.2
done
test "$(sudo -n ip netns exec "$cloud" getent ahostsv4 attachment-private.fixture.aic.example.net | awk '{print $1}' | sort -u)" = 127.0.0.1
test "$(sudo -n ip netns exec "$cloud" getent ahostsv4 attachment-mixed.fixture.aic.example.net | awk '{print $1}' | sort -u)" = $'11.251.0.2\n127.0.0.1'
python3 - "$fixture" <<'PY'
import pathlib,sys
sys.path.insert(0,"tests")
from tls_fixture import ca,leaf
root=pathlib.Path(sys.argv[1])
cert,key=ca(root,"provider-ca")
leaf(root,cert,key,"provider-server","DNS:attachment-one.fixture.aic.example.net,DNS:attachment-two.fixture.aic.example.net")
PY
# This sysctl affects only the disposable provider namespace, and the
# provider daemon runs as the unprivileged CI uid (not root).
sudo -n ip netns exec "$provider" sysctl -qw net.ipv4.ip_unprivileged_port_start=443
sudo -n ip netns exec "$provider" sudo -n -u "#$(id -u)" -- python3 tests/shared_attachment_matrix.py \
  "$fixture" "$fixture/provider-server.pem" "$fixture/provider-server.key" &
for _ in $(seq 1 100); do test ! -f "$fixture/ready" || break; sleep .05; done
test -f "$fixture/ready"

# Explicit loopback-only endpoints and exact ports from the disposable job.
# Print ports only, never synthetic database/NATS URL or passwords.
ports_raw=$(python3 - <<'PY'
import os,urllib.parse
ports=set()
for k in ("AIC_POSTGRES_URL","AIC_TEST_PG_URL","AIC_TEST_CLUSTER_PG_URL","AIC_TEST_NATS_ENDPOINT"):
    if not os.environ.get(k):continue
    u=urllib.parse.urlsplit(os.environ[k])
    if u.hostname not in ("127.0.0.1","localhost") or not u.port or u.port<=1024:
        raise SystemExit("non-disposable fixture endpoint refused")
    ports.add(u.port)
for p in sorted(ports):print(p)
PY
)
ports=()
if [[ -n "$ports_raw" ]]; then mapfile -t ports <<< "$ports_raw"; fi
for p in "${ports[@]}"; do
  python3 tests/shared_attachment_port_bridge.py host "$fixture/port-$p.sock" "$p" &
  host_children+=("$!")
  for _ in $(seq 1 100); do test ! -S "$fixture/port-$p.sock" || break; sleep .05; done
  test -S "$fixture/port-$p.sock"
  sudo -n ip netns exec "$cloud" sudo -n -u "#$(id -u)" -- python3 tests/shared_attachment_port_bridge.py guest "$fixture/port-$p.sock" "$p" &
  for _ in $(seq 1 100); do
    if sudo -n ip netns exec "$cloud" python3 -c "import socket;socket.create_connection(('127.0.0.1',$p),.2).close()" 2>/dev/null; then break; fi
    sleep .05
  done
  sudo -n ip netns exec "$cloud" python3 -c "import socket;socket.create_connection(('127.0.0.1',$p),1).close()"
done

# The explicit CA file is the fixture process's normal OS trust source only.
# No production code accepts a test transport/address override.
test_env=()
while IFS= read -r name; do
  case "$name" in
    AIC_TEST_*|AIC_SHARED_AGENT_BIN|AIC_FILE_TRANSFER_AGENT|AIC_TENANT_RELAY_MATRIX|AIC_POSTGRES_URL|AIC_POSTGRES_TLS|AIC_SHARED_OLD_AGENT_BIN)
      test_env+=("$name=${!name}");;
  esac
done < <(compgen -e)
if [[ -n "$gateway_native" ]]; then
  test_env+=("AIC_TEST_GATEWAY_NATIVE_ROOT=$gateway_native")
fi
sudo -n ip netns exec "$cloud" sudo -n -u "#$(id -u)" -- env \
  "${test_env[@]}" AIC_TEST_SHARED_ATTACHMENT=1 AIC_SHARED_ATTACHMENT_FIXTURE_DIR="$fixture" \
  SSL_CERT_FILE="$fixture/provider-ca.pem" PYTHONDONTWRITEBYTECODE=1 GITHUB_ACTIONS=true "$@"
