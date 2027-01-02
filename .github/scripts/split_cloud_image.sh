#!/usr/bin/env bash
# Only called from the independently guarded release/rehearsal jobs.
set -euo pipefail
role="$1"; mode="$2"; dist="$3"; run="$GITHUB_RUN_ID"
case "$role" in business|connection) ;; *) exit 2;; esac
case "$mode" in rehearsal|published) ;; *) exit 2;; esac
script=.github/scripts/split_cloud_release.py
version="$(python3 "$script" check --role "$role")"
source="$(git rev-parse HEAD)"
mkdir "$RUNNER_TEMP/split-context" "$RUNNER_TEMP/split-context/release-channel" "$RUNNER_TEMP/split-legacy"
context="$RUNNER_TEMP/split-context"
python3 "$script" record --role "$role" --dist "$dist" --run "$run" > "$RUNNER_TEMP/record.json"
archive="$dist/ai-commander-$version-linux-x86_64-cloud-$role.tar.gz"
tar -xOf "$archive" "cloud-$role" > "$context/server"
python3 - "$RUNNER_TEMP/record.json" "$context/server" "$role" <<'PY'
import hashlib,json,pathlib,sys
record=json.load(open(sys.argv[1]));binary=pathlib.Path(sys.argv[2]).read_bytes()
assert record["members"]["cloud-"+sys.argv[3]]=={"size":len(binary),"sha256":hashlib.sha256(binary).hexdigest()}
PY
# Same frozen native signed channel as existing unified release, no secret.
gh release download v0.3.9 -R hctty27/ai-commander -D "$RUNNER_TEMP/split-legacy" -p release-channel.tar.gz
echo "f3a88a59f271ec6f97848a91c9d581a6a218a5d7febbf30f0201cbbae3de1dea  $RUNNER_TEMP/split-legacy/release-channel.tar.gz" | sha256sum -c -
tar -xzf "$RUNNER_TEMP/split-legacy/release-channel.tar.gz" -C "$context/release-channel"
chmod -R a+rX "$context/release-channel"
chmod 0755 "$context/server"
if [ "$mode" = published ]; then
  test "$GITHUB_REF_TYPE" = tag
  test "$GITHUB_REF_NAME" = "$role-$version"
  image="ghcr.io/${GITHUB_REPOSITORY_OWNER,,}/ai-commander-$role"
  printf '%s' "$GH_TOKEN" | docker login ghcr.io -u "$GITHUB_ACTOR" --password-stdin
else
  test "$GITHUB_REF_TYPE" != tag
  image="localhost:5000/ai-commander-$role"
  docker run -d --name split-proof-registry -p 127.0.0.1:5000:5000 registry:2
  for i in $(seq 1 30); do
    if curl -fsS --max-time 2 http://localhost:5000/v2/ >/dev/null; then break; fi
    sleep 1
  done
  curl -fsS --max-time 2 http://localhost:5000/v2/ >/dev/null
fi
tag="$image:$version"
docker build --platform linux/amd64 \
  --label "org.opencontainers.image.source=https://github.com/$GITHUB_REPOSITORY" \
  --label "org.opencontainers.image.revision=$source" \
  --label "org.opencontainers.image.version=$version" \
  --label "io.ai-commander.cloud.role=$role" \
  -t "$tag" -f Dockerfile.release "$context"
test "$(docker image inspect --format '{{.Config.User}}' "$tag")" = '65532:65532'
case "$role" in business) label=Business;; connection) label=Connection;; esac
test "$(docker run --rm --read-only "$tag" version)" = "AI Commander Cloud $label $version"
if docker manifest inspect "$tag" >/dev/null 2>&1; then
  test "$mode" = published
  docker pull "$tag"
  test "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$tag")" = "$source"
  test "$(docker image inspect --format '{{index .Config.Labels "io.ai-commander.cloud.role"}}' "$tag")" = "$role"
else
  docker push "$tag"
fi
digest="$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$tag" | grep "^$image@sha256:" | head -1)"
test -n "$digest"
# Independently pull and compare immutable target bytes.
docker pull "$digest"
cid="$(docker create "$digest")"
trap 'docker rm -f "$cid" >/dev/null 2>&1 || true; docker logout ghcr.io >/dev/null 2>&1 || true; docker rm -f split-proof-registry >/dev/null 2>&1 || true' EXIT
docker cp "$cid:/server" "$RUNNER_TEMP/split-verified-server"
docker cp "$cid:/release-channel" "$RUNNER_TEMP/split-verified-channel"
cmp "$RUNNER_TEMP/split-verified-server" "$context/server"
diff -qr "$RUNNER_TEMP/split-verified-channel" "$context/release-channel"
test "$(docker image inspect --format '{{.Config.User}}' "$digest")" = 65532:65532
test "$(docker run --rm --read-only "$digest" version)" = "AI Commander Cloud $label $version"
printf '%s\n' "$digest" > "$RUNNER_TEMP/split-image-digest"
