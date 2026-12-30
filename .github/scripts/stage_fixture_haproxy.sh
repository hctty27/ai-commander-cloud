#!/usr/bin/env bash
set -euo pipefail
# Disposable GitHub runner only. Stage the same official Alpine image used by
# the regular Docker gateway. No package install, daemon/service, exposed port,
# or host network changes; only the selected image's actual ELF dependencies.
test "${GITHUB_ACTIONS:-}" = true
test "$(id -u)" -ne 0
test "$#" -eq 1
out="$1"
test ! -e "$out" && test ! -L "$out"
mkdir -m 700 "$out"
mkdir -m 700 "$out/lib"
image_tag=haproxy:3.2-alpine
docker pull "$image_tag"
image=$(docker image inspect --format '{{.Id}}' "$image_tag")
[[ "$image" =~ ^sha256:[0-9a-f]{64}$ ]]
arch=$(docker image inspect --format '{{.Architecture}}' "$image")
case "$arch:$(uname -m)" in
  amd64:x86_64) loader=/lib/ld-musl-x86_64.so.1 ;;
  arm64:aarch64) loader=/lib/ld-musl-aarch64.so.1 ;;
  *) echo "unsupported fixture image architecture" >&2; exit 1 ;;
esac
binary=/usr/local/sbin/haproxy
cid=
cleanup() { if [[ -n "$cid" ]]; then docker rm "$cid" >/dev/null 2>&1 || true; fi; }
trap cleanup EXIT
# Resolve SONAME dependencies inside the exact image, with no networking.
# Only copy those actual regular resolved files (including musl itself).
docker run --rm --network none --read-only --user "$(id -u):$(id -g)" \
  --entrypoint "$loader" "$image" --list "$binary" > "$out/dependencies.txt"
python3 - "$out/dependencies.txt" "$loader" > "$out/copy-list.tsv" <<'PY'
import pathlib,re,sys
text=pathlib.Path(sys.argv[1]).read_text()
loader=sys.argv[2]
rows={}
for line in text.splitlines():
    parts=line.strip().split()
    if not parts:continue
    if len(parts)==2 and parts[0]==loader and re.fullmatch(r"\(0x[0-9a-fA-F]+\)",parts[1]):continue
    if len(parts)==4 and parts[1]=="=>" and re.fullmatch(r"\(0x[0-9a-fA-F]+\)",parts[3]):
        name,path=parts[0],parts[2]
        if (not re.fullmatch(r"[A-Za-z0-9_.+-]+\.so(?:\.[A-Za-z0-9_.+-]+)?",name)
                or not re.fullmatch(r"/(?:lib|usr/lib|usr/local/lib)/[A-Za-z0-9_.+-]+",path)):
            raise SystemExit("unexpected image ELF dependency")
        if name in rows and rows[name]!=path:raise SystemExit("ambiguous image SONAME")
        rows[name]=path
    else:raise SystemExit("unexpected image loader output")
if not rows:raise SystemExit("missing image ELF dependencies")
for name,path in sorted(rows.items()):print(name,path,sep="\t")
PY
cid=$(docker create --network none --entrypoint "$loader" "$image")
docker cp -L "$cid:$loader" "$out/loader"
docker cp -L "$cid:$binary" "$out/haproxy"
while IFS=$'\t' read -r name path; do
  test ! -e "$out/lib/$name" && test ! -L "$out/lib/$name"
  docker cp -L "$cid:$path" "$out/lib/$name"
  test -f "$out/lib/$name" && test ! -L "$out/lib/$name"
  chmod 400 "$out/lib/$name"
done < "$out/copy-list.tsv"
test -f "$out/loader" && test ! -L "$out/loader"
test -f "$out/haproxy" && test ! -L "$out/haproxy"
chmod 500 "$out/loader" "$out/haproxy"
printf '%s\n' "$image" > "$out/image-id"
chmod 400 "$out/image-id"
printf 'Staged exact fixture HAProxy image %s\n' "$image"
"$out/loader" --library-path "$out/lib" "$out/haproxy" -v
