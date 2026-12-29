#!/usr/bin/env python3
"""Optional immutable Cloud package mirror, using Cloud-scoped credentials only."""
import json,os,pathlib,re,subprocess,sys,tempfile
from cloud_release import public_key, verify
from activate_agent import digest,require
dist=pathlib.Path(sys.argv[1])
public=public_key(os.environ["AIC_CLOUD_RELEASE_PUBLIC_KEY_HEX"])
raw=json.loads((dist/"release-manifest.json").read_text())
verified=verify(dist,public,True,raw["cloud_image"])
version=verified["version"]
name=verified["packages"][0]["name"]
endpoint=os.environ["AIC_CLOUD_R2_ENDPOINT"]
bucket=os.environ["AIC_CLOUD_R2_BUCKET"]
require(re.fullmatch(r"https://[0-9a-f]{32}\.r2\.cloudflarestorage\.com",endpoint),"invalid R2 endpoint")
require(re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]",bucket),"invalid R2 bucket")
data=(dist/name).read_bytes()
key=f"{version}/packages/{name}"
def aws(*args):
    return subprocess.run(["aws","--endpoint-url",endpoint,"s3api",*args],capture_output=True,text=True)
with tempfile.TemporaryDirectory() as td:
    expected=pathlib.Path(td)/"package";expected.write_bytes(data)
    check=pathlib.Path(td)/"verified"
    put=aws("put-object","--bucket",bucket,"--key",key,"--body",str(expected),"--if-none-match","*","--content-type","application/octet-stream","--metadata","sha256="+digest(data))
    if put.returncode:
        require("PreconditionFailed" in put.stderr or "ObjectLockedByBucketPolicy" in put.stderr,"R2 create-only upload failed")
    get=aws("get-object","--bucket",bucket,"--key",key,str(check))
    require(get.returncode==0 and check.read_bytes()==data,"R2 object differs; refusing overwrite")
    require(json.loads(get.stdout).get("Metadata",{}).get("sha256")==digest(data),"R2 SHA metadata differs")
print("Verified immutable Cloud R2 package:",key)
