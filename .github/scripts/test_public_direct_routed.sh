#!/usr/bin/env bash
set -euo pipefail
# Disposable isolated network only: no physical interfaces, public Internet,
# default routes, host routing/NAT/firewall modifications or real credentials.
cloud=aic-pd-cloud
source=aic-pd-src
dest=aic-pd-dst
fallback=aic-pd-fallback
names=("$cloud" "$source" "$dest" "$fallback")
made=()
created_hosts=()
made_links=()
cleanup() {
  for n in "${made[@]}"; do
    sudo -n ip netns pids "$n" | xargs -r sudo -n kill -TERM || true
  done
  for n in "${made[@]}"; do
    sudo -n ip netns pids "$n" | xargs -r sudo -n kill -KILL || true
    sudo -n ip netns del "$n" || true
  done
  for link in "${made_links[@]}"; do
    if sudo -n ip link show "$link" >/dev/null 2>&1; then sudo -n ip link del "$link" || true; fi
  done
  for n in "${created_hosts[@]}"; do
    sudo -n rm -f "/etc/netns/$n/hosts"
    sudo -n rmdir "/etc/netns/$n" || true
  done
}
trap cleanup EXIT
test "$(id -u)" -ne 0
native="$(realpath "${1:?exact native Agent binary required}")"
test -x "$native"
for n in "${names[@]}"; do
  if sudo -n ip netns list | awk '{print $1}' | grep -Fxq "$n"; then exit 1; fi
  test ! -e "/etc/netns/$n"
done
for n in "${names[@]}"; do
  sudo -n ip netns add "$n"
  made+=("$n")
  sudo -n mkdir -p "/etc/netns/$n"
  created_hosts+=("$n")
  # The trusted fixture DNS name remains localhost with its synthetic CA;
  # this bind-mounted hosts file is confined to the test network namespace.
  printf '10.251.0.1 localhost\n127.0.1.1 %s\n' "$(hostname)" | sudo -n tee "/etc/netns/$n/hosts" >/dev/null
  sudo -n ip -n "$n" link set lo up
done
sudo -n ip -n "$cloud" link add pd-br type bridge
sudo -n ip -n "$cloud" addr add 10.251.0.1/32 dev pd-br
sudo -n ip -n "$cloud" link set pd-br up
index=0
for n in "$source" "$dest" "$fallback"; do
  index=$((index+1))
  public="11.$((41+index)).0.2"
  sudo -n ip link add "pd-c$index" type veth peer name "pd-a$index"
  made_links+=("pd-c$index" "pd-a$index")
  sudo -n ip link set "pd-c$index" netns "$cloud"
  sudo -n ip link set "pd-a$index" netns "$n"
  sudo -n ip -n "$cloud" link set "pd-c$index" master pd-br
  sudo -n ip -n "$cloud" link set "pd-c$index" up
  sudo -n ip -n "$n" link set "pd-a$index" name pd-agent
  sudo -n ip -n "$n" addr add "$public/32" dev pd-agent
  sudo -n ip -n "$n" link set pd-agent up
  sudo -n ip -n "$n" route add 10.251.0.1/32 dev pd-agent src "$public"
  sudo -n ip -n "$cloud" route add "$public/32" dev pd-br src 10.251.0.1
done
sudo -n ip -n "$source" route add 11.43.0.2/32 dev pd-agent src 11.42.0.2
sudo -n ip -n "$dest" route add 11.42.0.2/32 dev pd-agent src 11.43.0.2
# Fallback peer has only its Cloud route, no direct route to the source.
for n in "${names[@]}"; do
  test -z "$(sudo -n ip -n "$n" -4 route show default)"
  test -z "$(sudo -n ip -n "$n" -6 route show default)"
done
if sudo -n ip -n "$fallback" route get 11.42.0.2 >/dev/null 2>&1; then exit 1; fi
for n in "${names[@]}"; do
  test "$(sudo -n ip netns exec "$n" getent ahostsv4 localhost | awk 'NR==1{print $1}')" = 10.251.0.1
done
sudo -n ip netns exec "$cloud" sudo -n -u "#$(id -u)" -- env \
  AIC_TEST_PUBLIC_DIRECT_ROUTED=1 AIC_PUBLIC_DIRECT_AGENT="$native" \
  python3 tests/tenant_account_http.py
