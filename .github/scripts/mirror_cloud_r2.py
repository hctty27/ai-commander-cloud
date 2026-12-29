#!/usr/bin/env python3
"""Optional immutable Cloud package mirror, using Cloud-scoped credentials only."""
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

from cloud_release import public_key, verify
from activate_agent import digest, numbers, require


def cloud_object_key(version, name):
    # Existing Cloud releases through the split baseline remain at their
    # original flat keys. Only future independent releases use this writer.
    require(numbers(version) > numbers("v0.3.10"), "refusing historical Cloud mirror migration")
    require(name == f"ai-commander-{version}-linux-x86_64-server.tar.gz", "foreign Cloud package")
    return f"cloud/{version}/packages/{name}"


def aws(endpoint, *args):
    return subprocess.run(["aws", "--endpoint-url", endpoint, "s3api", *args], capture_output=True, text=True)


def upload(dist, manifest_public_key, endpoint, bucket, request=aws):
    public = public_key(manifest_public_key)
    raw = json.loads((dist / "release-manifest.json").read_text())
    verified = verify(dist, public, True, raw["cloud_image"])
    version = verified["version"]
    name = verified["packages"][0]["name"]
    require(re.fullmatch(r"https://[0-9a-f]{32}\.r2\.cloudflarestorage\.com", endpoint), "invalid R2 endpoint")
    require(re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", bucket), "invalid R2 bucket")
    data = (dist / name).read_bytes()
    key = cloud_object_key(version, name)
    with tempfile.TemporaryDirectory() as td:
        expected = pathlib.Path(td) / "package"
        expected.write_bytes(data)
        check = pathlib.Path(td) / "verified"
        put = request(endpoint, "put-object", "--bucket", bucket, "--key", key, "--body", str(expected),
                      "--if-none-match", "*", "--content-type", "application/octet-stream",
                      "--metadata", "sha256=" + digest(data))
        if put.returncode:
            require("PreconditionFailed" in put.stderr or "ObjectLockedByBucketPolicy" in put.stderr,
                    "R2 create-only upload failed")
        get = request(endpoint, "get-object", "--bucket", bucket, "--key", key, str(check))
        require(get.returncode == 0 and check.read_bytes() == data, "R2 object differs; refusing overwrite")
        require(json.loads(get.stdout).get("Metadata", {}).get("sha256") == digest(data), "R2 SHA metadata differs")
    print("Verified immutable Cloud R2 package:", key)


if __name__ == "__main__":
    upload(pathlib.Path(sys.argv[1]), os.environ["AIC_CLOUD_RELEASE_PUBLIC_KEY_HEX"],
           os.environ["AIC_CLOUD_R2_ENDPOINT"], os.environ["AIC_CLOUD_R2_BUCKET"])
