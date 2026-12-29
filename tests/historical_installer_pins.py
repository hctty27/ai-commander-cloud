"""Prove relocation did not change any already-published bootstrap bytes."""
import hashlib
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
pins=json.loads((ROOT/"tests/historical_installer_pins.json").read_text())
expected=pins["files"]
assert len(expected)==13
actual={p.relative_to(ROOT).as_posix() for p in (ROOT/"scripts").glob("install-remote-*")}
assert actual==set(expected)
for name, metadata in expected.items():
    path=ROOT/name
    assert path.is_file() and not path.is_symlink()
    raw=path.read_bytes()
    assert len(raw)==metadata["size"] and hashlib.sha256(raw).hexdigest()==metadata["sha256"],name
assert not (ROOT/"cloud").exists()
print("PASS 13 frozen historical installer snapshots match exact pre-flatten hashes")
