#!/usr/bin/env python3
"""Independent Cloud split component packages, manifests and signature verification."""
import argparse
import gzip
import io
import json
import pathlib
import re
import subprocess
import struct
import tarfile

from activate_agent import digest, numbers, pin, require, sequence, sign, verify_signature, openssl
from cloud_release import ROOT, PROTOCOL_REPO, git, public_key, version as unified_version

DOMAIN = b"AI-COMMANDER/cloud-split-component-manifest/v1\0"
ROLES = ("business", "connection")
MAX_MEMBER = 128 * 1024 * 1024
MANIFEST = "release-manifest.json"
SIGNATURE = "split-cloud-release.sig"
SUMS = "SHA256SUMS"


def identity(role):
    require(role in ROLES, "invalid role")
    raw = (ROOT / f"release.{role}.version").read_text()
    version = raw.strip()
    require(raw == version + "\n" and numbers(version) >= numbers("v0.7.4"), "invalid split version")
    _, revision = unified_version()
    epoch = re.findall(r"^const CLUSTER_PROTOCOL_EPOCH: i32 = ([1-9][0-9]*);$",
                       (ROOT / "src/storage/cluster.rs").read_text(), re.MULTILINE)
    require(len(epoch) == 1, "cluster compatibility epoch missing")
    return {
        "component": f"cloud-{role}",
        "role": role,
        "version": version,
        "tag": f"{role}-{version}",
        "sequence": sequence(version),
        "protocol_repository": PROTOCOL_REPO,
        "protocol_revision": revision,
        "cluster_protocol_epoch": int(epoch[0]),
        "source_commit": git("rev-parse", "HEAD"),
        "source_tree": git("rev-parse", "HEAD^{tree}"),
    }


def package_name(meta):
    return f"ai-commander-{meta['version']}-linux-x86_64-{meta['component']}.tar.gz"


def sums(data):
    return "".join(f"{digest(raw)}  {name}\n" for name, raw in sorted(data.items())).encode()


def read(path, maximum=MAX_MEMBER):
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= maximum,
            "invalid release file")
    return path.read_bytes()


def static_elf(binary):
    require(len(binary) > 64 and binary[:6] == b"\x7fELF\x02\x01" and binary[18:20] == b"\x3e\0",
            "not x86-64 ELF")
    offset = struct.unpack_from("<Q", binary, 32)[0]
    width, count = struct.unpack_from("<HH", binary, 54)
    require(width >= 56 and count > 0 and offset >= 64 and offset + width * count <= len(binary),
            "invalid program headers")
    types = [struct.unpack_from("<I", binary, offset + width * i)[0] for i in range(count)]
    require(1 in types and 3 not in types, "split Cloud executable must have no ELF interpreter")


def archive_members(meta, run, binary):
    require(run > 0, "invalid build run")
    static_elf(binary)
    expected_version = f"AI Commander Cloud {meta['role'].title()} {meta['version']}".encode()
    # Runtime version and static ELF are additionally checked in the build workflow.
    require(meta["version"].encode() in binary and expected_version.split(b" "+meta["version"].encode())[0] in binary,
            "wrong compiled component")
    return {
        meta["component"]: binary,
        "BUILD-INFO.json": (json.dumps(meta | {"validated_ci_run": run}, sort_keys=True) + "\n").encode(),
        "LICENSE": read(ROOT / "LICENSE"),
        "compiled-service-profiles.md": read(ROOT / "docs/compiled-service-profiles.md"),
    }


def pack(role, binary, dist, run):
    meta = identity(role)
    expected = f"AI Commander Cloud {role.title()} {meta['version']}"
    require(subprocess.check_output([str(binary.resolve()), "version"], text=True).strip() == expected,
            "wrong executable version")
    data = archive_members(meta, run, read(binary))
    data[SUMS] = sums(data)
    dist.mkdir(parents=True, exist_ok=True)
    package = dist / package_name(meta)
    with package.open("xb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz, \
            tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, contents in sorted(data.items()):
            info = tarfile.TarInfo(name)
            info.size = len(contents)
            info.mode = 0o755 if name == meta["component"] else 0o644
            archive.addfile(info, io.BytesIO(contents))
    print(json.dumps(record(role, dist, run), sort_keys=True))


def record(role, dist, run):
    meta = identity(role)
    package = dist / package_name(meta)
    raw = read(package)
    names = {meta["component"], "BUILD-INFO.json", "LICENSE", "compiled-service-profiles.md", SUMS}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        entries = archive.getmembers()
        require(len(entries) == len(names) and {e.name for e in entries} == names, "archive member set mismatch")
        require(all(e.isfile() and 0 < e.size <= MAX_MEMBER and e.mtime == 0 and
                    e.uid == 0 and e.gid == 0 and e.mode == (0o755 if e.name == meta["component"] else 0o644)
                    for e in entries), "unsafe package member")
        require(sum(e.size for e in entries) <= MAX_MEMBER + 1024 * 1024, "oversized release archive")
        data = {e.name: archive.extractfile(e).read() for e in entries}
    require(data.pop(SUMS) == sums(data), "archive checksum mismatch")
    require(data == archive_members(meta, run, data[meta["component"]]), "archive provenance mismatch")
    return {"name": package.name, **pin(raw), "members": {n: pin(b) for n, b in sorted(data.items())}}


def valid_image(role, image, published):
    suffix = rf"/ai-commander-{role}@sha256:[a-f0-9]{{64}}"
    # A rehearsal manifest is never accepted as a published artifact.
    prefix = r"ghcr\.io/[a-z0-9_.-]+" if published else r"localhost:5000"
    require(re.fullmatch(prefix + suffix, image or ""), "invalid role-specific immutable image digest")


def assemble(role, dist, key, public, run, published, image):
    meta = identity(role)
    valid_image(role, image, published)
    require(openssl("pkey", "-in", key, "-pubout", "-outform", "DER")[-32:] == public, "Cloud signing key mismatch")
    body = meta | {
        "build_ci_run": run, "integration_ci_run": run,
        "publisher_public_key_id": digest(public), "published": published,
        "installer_channel_activated": False,
        "image": image, "packages": [record(role, dist, run)],
    }
    (dist / MANIFEST).write_text(json.dumps(body, sort_keys=True, indent=2) + "\n")
    (dist / SIGNATURE).write_bytes(sign((dist / MANIFEST).read_bytes(), key, DOMAIN))
    names = (package_name(meta), MANIFEST, SIGNATURE)
    (dist / SUMS).write_bytes(sums({n: read(dist / n) for n in names}))
    verify(role, dist, public, run, published, image)


def verify(role, dist, public, run, published, image):
    meta = identity(role)
    valid_image(role, image, published)
    names = (package_name(meta), MANIFEST, SIGNATURE)
    require(read(dist / SUMS, 8192) == sums({n: read(dist / n) for n in names}), "release checksum mismatch")
    raw = read(dist / MANIFEST, 65536)
    verify_signature(raw, read(dist / SIGNATURE, 64), public, DOMAIN)
    expected = meta | {
        "build_ci_run": run, "integration_ci_run": run,
        "publisher_public_key_id": digest(public), "published": published,
        "installer_channel_activated": False,
        "image": image, "packages": [record(role, dist, run)],
    }
    require(json.loads(raw) == expected, "split manifest identity, image or provenance mismatch")
    require(set(p.name for p in dist.iterdir()) == set(names) | {SUMS}, "unexpected release files")
    print(json.dumps(expected, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["check", "pack", "record", "assemble", "verify"])
    parser.add_argument("--role", required=True, choices=ROLES)
    parser.add_argument("--tag")
    parser.add_argument("--dist", type=pathlib.Path)
    parser.add_argument("--binary", type=pathlib.Path)
    parser.add_argument("--run", type=int)
    parser.add_argument("--key", type=pathlib.Path)
    parser.add_argument("--public-key")
    parser.add_argument("--image")
    parser.add_argument("--published", action="store_true")
    a = parser.parse_args()
    meta = identity(a.role)
    if a.command == "check":
        require(a.tag is None or a.tag == meta["tag"], "tag/version/role mismatch")
        print(meta["version"])
    elif a.command == "pack":
        pack(a.role, a.binary, a.dist, a.run)
    elif a.command == "record":
        print(json.dumps(record(a.role, a.dist, a.run), sort_keys=True))
    elif a.command == "assemble":
        assemble(a.role, a.dist, a.key, public_key(a.public_key), a.run, a.published, a.image)
    else:
        verify(a.role, a.dist, public_key(a.public_key), a.run, a.published, a.image)


if __name__ == "__main__":
    main()
