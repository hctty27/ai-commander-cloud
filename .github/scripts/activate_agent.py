#!/usr/bin/env python3
"""Public-key-only verifier/activator for independently published Agent channels."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PUBLIC_KEY_HEX = "0a1c5a79a734eb7561e4a7a33bea45919e2aa92dcd82f1eb2d381712f3dc3ea1"
PUBLIC_KEY_HEX = DEFAULT_PUBLIC_KEY_HEX
if not re.fullmatch(r"[0-9a-f]{64}", PUBLIC_KEY_HEX):
    raise ValueError("AIC_RELEASE_PUBLIC_KEY_HEX must be 32 bytes of lowercase hex")
PUBLISHER = bytes.fromhex(PUBLIC_KEY_HEX)
PINNED_KEY = hashlib.sha256(PUBLISHER).hexdigest()
RELEASE_ORIGIN = os.environ.get("AIC_RELEASE_ORIGIN") or "https://ai-commander.hcsi.cc"
if not re.fullmatch(r"https://[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[1-9][0-9]{0,4})?", RELEASE_ORIGIN):
    raise ValueError("AIC_RELEASE_ORIGIN must be a canonical HTTPS origin")
TAG_RE = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")
MAX_COMPONENT = (1 << 21) - 1
def check(condition, message):
    if not condition:
        raise ValueError(message)


def numbers(tag):
    m = TAG_RE.fullmatch(tag)
    check(m is not None, "expected stable vMAJOR.MINOR.PATCH")
    parts = tuple(map(int, m.groups()))
    check(any(parts) and all(n <= MAX_COMPONENT for n in parts), "invalid release version range")
    return parts


def sequence(tag):
    major, minor, patch = numbers(tag)
    return (major << 42) | (minor << 21) | patch


MANIFEST_DOMAIN = b"AI-COMMANDER/official-release-manifest/v1\0"
CHANNEL_DOMAIN = b"AI-COMMANDER/release-channel-index/v1\0"
SPKI = bytes.fromhex("302a300506032b6570032100")
MAX_SCRIPT = 256 * 1024
MAX_TOTAL = 64 * 1024 * 1024
def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pin(data):
    return {"sha256": digest(data), "size": len(data)}


def openssl(*args):
    return subprocess.check_output(["openssl", *map(str, args)], stderr=subprocess.PIPE)


def verify_signature(data, signature, public, domain):
    require(len(signature) == 64 and len(public) == 32, "invalid signature/key size")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "pub").write_bytes(SPKI + public)
        (root / "data").write_bytes(domain + data)
        (root / "sig").write_bytes(signature)
        openssl("pkeyutl", "-verify", "-pubin", "-inkey", root / "pub", "-keyform", "DER",
                "-rawin", "-in", root / "data", "-sigfile", root / "sig")


def sign(data, key, domain):
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / "data"
        f.write_bytes(domain + data)
        return openssl("pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", f)


def b64decode(s):
    value = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    require(base64.urlsafe_b64encode(value).rstrip(b"=").decode() == s, "invalid base64url")
    return value


def parse_release(envelope, public, version, platforms=("linux", "windows")):
    require(len(envelope) <= 32768, "manifest too large")
    signed = json.loads(envelope)
    require(set(signed) == {"payload", "signature"}, "bad envelope")
    payload = b64decode(signed["payload"])
    verify_signature(payload, b64decode(signed["signature"]), public, MANIFEST_DOMAIN)
    manifest = json.loads(payload)
    require(manifest["manifest_version"] == 1 and manifest["publisher_key_id"] == digest(public)
            and manifest["version"] == version and manifest["sequence"] == sequence(version),
            "signed release identity mismatch")
    require(0 < manifest["published_at"] < manifest["expires_at"], "bad signed release time")
    artifacts = {a["platform"]: a for a in manifest["artifacts"]}
    require(len(manifest["artifacts"]) == len(platforms) and set(artifacts) == set(platforms), "bad platforms")
    for platform, artifact in artifacts.items():
        require(artifact["arch"] == "x86_64", "bad arch")
        members = ("archive", "agent") if platform == "linux" else ("archive", "agent", "tray", "boot_helper")
        for name in members:
            p = artifact[name]
            require(set(p) == {"size", "sha256"} and type(p["size"]) is int and 0 < p["size"] <= MAX_TOTAL
                    and re.fullmatch("[a-f0-9]{64}", p["sha256"]), "bad file pin")
    return artifacts



import shutil
LEGACY_VERSION = "v0.3.9"
COMPONENTS = {
    "linux-agent": ("agent/releases/linux.version", "agent", "linux", "linux-agent.record.json", "linux-x86_64-agent.tar.gz", "linux-x86_64-musl"),
    "windows-agent": ("agent/releases/windows.version", "agent", "windows", "windows-agent.record.json", "windows-x64-agent.zip", "windows-x64"),
}
SCRIPTS = {"linux": ("linux.sh",), "windows": ("windows.ps1", "windows-repair.ps1")}
def verify_channel(bundle, platform, version, public=PUBLISHER):
    require(numbers(version) > numbers(LEGACY_VERSION), "invalid component release version")
    name = f"ai-commander-{version}-{COMPONENTS[platform+'-agent'][4]}"
    scripts = {f"versions/{version}/{name}" for name in SCRIPTS[platform]}
    expected = scripts | {"index.json","index.sig","official-release.json","packages/"+name}
    files = {}
    total = 0
    with tarfile.open(bundle,"r:gz") as tf:
        for member in tf:
            require(member.isfile() and member.name in expected and member.name not in files, "unknown/duplicate/unsafe channel path")
            maximum = MAX_SCRIPT if member.name in scripts else (512*1024 if member.name == "index.json" else 64 if member.name == "index.sig" else 32768 if member.name == "official-release.json" else MAX_TOTAL)
            total += member.size
            require(0 < member.size <= maximum and total <= MAX_TOTAL + 512*1024 + 64, "channel bounds exceeded")
            files[member.name] = tf.extractfile(member).read()
    require(set(files) == expected, "missing component channel file")
    verify_signature(files["index.json"], files["index.sig"], public, CHANNEL_DOMAIN)
    idx = json.loads(files["index.json"])
    require(set(idx) == {"format","version","files"} and idx["format"] == 1 and idx["version"] == version and set(idx["files"]) == expected-{"index.json","index.sig"}, "component index identity mismatch")
    for key, value in idx["files"].items():
        require(pin(files[key]) == value, "signed member integrity mismatch")
    pinned = parse_release(files["official-release.json"],public,version,(platform,))[platform]
    require(pin(files["packages/"+name]) == pinned["archive"], "signed archive differs from index")
    return files


def activate(bundle,platform,version,root,public=PUBLISHER):
    import fcntl
    files=verify_channel(bundle,platform,version,public)
    root=root.resolve(strict=True)
    require(root.is_dir(),"component root must exist")
    base=root/platform
    base.mkdir(mode=0o755,exist_ok=True)
    require(base.is_dir() and not base.is_symlink(),"unsafe component directory")
    lock=base/".activation.lock"
    fd=os.open(lock,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        _activate_locked(base,files,version)
    finally: os.close(fd)
    print("Activated",platform,version,"; hot-reload-enabled Cloud refreshes automatically; older Cloud binaries require restart")


def _activate_locked(base,files,version):
    pointer=base/"active"
    if pointer.exists():
        require(pointer.is_file() and not pointer.is_symlink(),"unsafe current pointer")
        old=pointer.read_text().strip()
        require(numbers(version)>=numbers(old),"refusing component downgrade")
    target=base/version
    if target.exists():
        require(target.is_dir() and not target.is_symlink(),"unsafe immutable version directory")
        for name,data in files.items():
            require((target/name).is_file() and not (target/name).is_symlink() and (target/name).read_bytes()==data,"existing component bytes differ")
    else:
        tmp=Path(tempfile.mkdtemp(prefix=".component-",dir=base))
        try:
            for name,data in files.items():
                f=tmp/name
                f.parent.mkdir(parents=True,exist_ok=True)
                with f.open("xb") as stream: stream.write(data);stream.flush();os.fsync(stream.fileno())
                f.chmod(0o444)
            tmp.chmod(0o755)
            tmp.rename(target)
        finally:
            if tmp.exists(): shutil.rmtree(tmp)
    with tempfile.NamedTemporaryFile(dir=base,prefix=".active-",delete=False) as stream:
        temp=Path(stream.name)
        stream.write((version+"\n").encode());stream.flush();os.fsync(stream.fileno())
    temp.chmod(0o444)
    temp.replace(pointer)
    fd=os.open(base,os.O_DIRECTORY)
    try: os.fsync(fd)
    finally: os.close(fd)



if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verify and activate a signed Agent release; no private key needed.")
    parser.add_argument("command", choices=["activate"])
    parser.add_argument("--platform", choices=SCRIPTS, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args()
    activate(args.bundle, args.platform, args.version, args.root)
