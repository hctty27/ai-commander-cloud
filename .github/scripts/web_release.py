#!/usr/bin/env python3
"""Independent deterministic Web publication; never deploys or mutates Cloud."""
import argparse
import gzip
import io
import json
import pathlib
import re
import subprocess
import tarfile
from activate_agent import digest, numbers, openssl, pin, require, sign, verify_signature
from cloud_release import public_key

ROOT = pathlib.Path(__file__).resolve().parents[2]
DOMAIN = b"AI-COMMANDER/web-component-manifest/v1\0"
MAX_FILE = 16 * 1024 * 1024


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args], text=True).strip()


def version():
    raw = (ROOT / "frontend/web.version").read_text()
    v = raw.strip()
    numbers(v)
    require(raw == v + "\n", "invalid Web version")
    return v


def canonical(data):
    return (json.dumps(data, sort_keys=True, indent=2) + "\n").encode()


def verify_files(files):
    require(set(files) >= {"index.html", "manifest.json", "_headers"}, "missing static files")
    manifest = json.loads(files["manifest.json"])
    require(manifest["format"] == 1 and manifest["version"] == version()
            and manifest["api_contract"] == 1 and manifest["same_origin_config"] == "/assets/dashboard-config.js", "wrong Web identity")
    require(len(manifest["assets"]) == 4, "invalid assets")
    expected = {"index.html", "manifest.json", "_headers"}
    for asset in manifest["assets"]:
        name = asset["path"].removeprefix("/")
        m = re.fullmatch(r"assets/(commander-icon|theme-init|dashboard)\.([a-f0-9]{64})\.(svg|css|js)", name)
        require(m and name not in expected and asset["sha256"] == m[2], "invalid asset name")
        require(name in files and pin(files[name]) == {"sha256": asset["sha256"], "size": asset["size"]},
                "asset integrity mismatch")
        expected.add(name)
    require(set(files) == expected, "unexpected static file")
    require(manifest["index"]["path"] == "/index.html"
            and pin(files["index.html"]) == {k: manifest["index"][k] for k in ("sha256", "size")},
            "index integrity mismatch")
    return manifest


def source_files(root):
    files = {}
    for p in root.rglob("*"):
        require(not p.is_symlink(), "symlink in static directory")
        if p.is_dir():
            continue
        require(p.is_file() and 0 < p.stat().st_size <= MAX_FILE, "invalid static file")
        files[p.relative_to(root).as_posix()] = p.read_bytes()
    verify_files(files)
    return files


def archive(files):
    output = io.BytesIO()
    with gzip.GzipFile(fileobj=output, mode="wb", mtime=0, filename="") as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for name, content in sorted(files.items()):
                item = tarfile.TarInfo(name)
                item.size, item.mode, item.mtime = len(content), 0o644, 0
                tar.addfile(item, io.BytesIO(content))
    return output.getvalue()


def unpack(raw):
    require(0 < len(raw) <= 32 * 1024 * 1024, "invalid archive size")
    files = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
        for item in tar:
            require(len(files) < 7 and item.isfile() and item.name not in files
                    and 0 < item.size <= MAX_FILE, "invalid archive member")
            require(item.name in {"index.html", "manifest.json", "_headers"}
                    or re.fullmatch(r"assets/[a-z-]+\.[a-f0-9]{64}\.(svg|css|js)", item.name),
                    "invalid archive member name")
            files[item.name] = tar.extractfile(item).read()
    verify_files(files)
    return files


def verify(dist, public, published):
    v = version()
    name = f"ai-commander-web-{v}.tar.gz"
    expected = {name, "web-release-manifest.json", "web-release.sig"}
    require({p.name for p in dist.iterdir()} == expected | {"SHA256SUMS"}, "unexpected release files")
    sums = {}
    for line in (dist / "SHA256SUMS").read_text().splitlines():
        m = re.fullmatch(r"([a-f0-9]{64})  ([A-Za-z0-9._-]+)", line)
        require(m and m[2] in expected and m[2] not in sums, "invalid release checksums")
        sums[m[2]] = m[1]
    require(set(sums) == expected, "missing release checksums")
    for filename, h in sums.items():
        p = dist / filename
        require(p.is_file() and not p.is_symlink() and 0 < p.stat().st_size <= 32 * 1024 * 1024
                and digest(p.read_bytes()) == h, "release checksum mismatch")
    raw = (dist / "web-release-manifest.json").read_bytes()
    verify_signature(raw, (dist / "web-release.sig").read_bytes(), public, DOMAIN)
    manifest = json.loads(raw)
    require(manifest["component"] == "web" and manifest["tag"] == "web-" + v
            and manifest["version"] == v and manifest["published"] is published
            and manifest["api_contract"] == 1
            and manifest["publisher_public_key_id"] == digest(public), "wrong release identity")
    require(manifest["source_commit"] == git("rev-parse", "HEAD")
            and manifest["source_tree"] == git("rev-parse", "HEAD^{tree}"), "wrong source")
    package = (dist / name).read_bytes()
    require(manifest["package"] == {"name": name, **pin(package)}, "archive pin mismatch")
    files = unpack(package)
    require(manifest["members"] == {name: pin(content) for name, content in sorted(files.items())},
            "archive member pin mismatch")
    require(archive(files) == package, "non-reproducible archive")
    return manifest


def assemble(static, dist, key, public, published, run):
    v = version()
    require(not dist.exists() or not any(dist.iterdir()), "release directory must be empty")
    files = source_files(static)
    raw = archive(files)
    name = f"ai-commander-web-{v}.tar.gz"
    require(openssl("pkey", "-in", key, "-pubout", "-outform", "DER")[-32:] == public,
            "Web signing key mismatch")
    manifest = {"component": "web", "version": v, "tag": "web-" + v,
                "published": published, "api_contract": 1, "publisher_public_key_id": digest(public),
                "source_commit": git("rev-parse", "HEAD"), "source_tree": git("rev-parse", "HEAD^{tree}"),
                "build_ci_run": int(run), "package": {"name": name, **pin(raw)},
                "members": {name: pin(content) for name, content in sorted(files.items())}}
    dist.mkdir(parents=True, exist_ok=True)
    (dist / name).write_bytes(raw)
    (dist / "web-release-manifest.json").write_bytes(canonical(manifest))
    (dist / "web-release.sig").write_bytes(sign(canonical(manifest), key, DOMAIN))
    (dist / "SHA256SUMS").write_text("".join(
        f"{digest((dist / n).read_bytes())}  {n}\n"
        for n in sorted((name, "web-release-manifest.json", "web-release.sig"))))
    verify(dist, public, published)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    check = sub.add_parser("check")
    check.add_argument("--tag")
    for command in ("assemble", "verify"):
        p = sub.add_parser(command)
        p.add_argument("--dist", required=True, type=pathlib.Path)
        p.add_argument("--public-key", required=True)
        p.add_argument("--published", action="store_true")
        if command == "assemble":
            p.add_argument("--static", required=True, type=pathlib.Path)
            p.add_argument("--key", required=True, type=pathlib.Path)
            p.add_argument("--run", required=True, type=int)
    a = parser.parse_args()
    if a.cmd == "check":
        v = version()
        require(not a.tag or a.tag == "web-" + v, "tag and Web version mismatch")
        print(v)
    elif a.cmd == "assemble":
        assemble(a.static, a.dist, a.key, public_key(a.public_key), a.published, a.run)
    else:
        verify(a.dist, public_key(a.public_key), a.published)
