#!/usr/bin/env python3
"""Verify compiled artifact boundaries before any release packaging."""
import gzip
import json
import os
from pathlib import Path
import subprocess
import sys

root = Path(sys.argv[1]).resolve()
base = Path(sys.argv[2]).resolve()
bins = {
    "baseline": base,
    "unified": root / "server",
    "business": root / "cloud-business",
    "connection": root / "cloud-connection",
}
data = {name: path.read_bytes() for name, path in bins.items()}
assert len({data[name] for name in ("unified", "business", "connection")}) == 3
for name, path in bins.items():
    print(json.dumps({
        "profile": name,
        "bytes": len(data[name]),
        "gzip_bytes": len(gzip.compress(data[name], compresslevel=9, mtime=0)),
    }), flush=True)
    # Dynamic dependencies, if any. These three builds use identical host
    # compiler/linker settings and release profile.
    subprocess.run(["readelf", "-d", str(path)], check=True)
    version = subprocess.check_output([str(path), "version"], text=True).strip()
    print(version, flush=True)
    prefix = "AI Commander Cloud"
    if name in ("business", "connection"):
        prefix += " " + name.title()
    assert version.startswith(prefix + " "), version

for asset in ("web/dashboard.js.gz", "web/dashboard.js.br", "web/product/index.html"):
    content = Path(asset).read_bytes()
    for name in ("baseline", "unified", "business"):
        assert content in data[name], (name, asset, "expected embedded asset")
    assert content not in data["connection"], (asset, "connection artifact carries frontend")

# A unique handshake-only diagnostic proves the business target does not
# carry the direct WebSocket handshake implementation after release linking.
marker = b"invalid full runtime readiness binding"
for name in ("baseline", "unified", "connection"):
    assert marker in data[name], (name, "expected native handshake marker")
assert marker not in data["business"], "business artifact carries device handshake"

clean = {k: v for k, v in os.environ.items() if not k.startswith("AIC_")}
for name in ("business", "connection"):
    invalid = subprocess.run(
        [str(bins[name]), "127.0.0.1:1", "/unused.sqlite"],
        env=clean | {"AIC_NAMED_HTTPS_MODE": "1", "AIC_SERVICE_ROLE": "unified"},
        timeout=10,
        capture_output=True,
        text=True,
    )
    assert invalid.returncode != 0 and "does not match compiled Cloud role" in invalid.stderr, invalid.stderr
    standalone = subprocess.run([str(bins[name]), "127.0.0.1:1"], env=clean, timeout=10, capture_output=True, text=True)
    assert standalone.returncode != 0 and "requires named HTTPS cluster mode" in standalone.stderr

print("Independent compiled profile boundaries verified.", flush=True)
