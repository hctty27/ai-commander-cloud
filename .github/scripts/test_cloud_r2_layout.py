"""No network: prove new Cloud prefix, historical refusal and create-only mirror."""
import json
import pathlib
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

import mirror_cloud_r2 as mirror
from activate_agent import digest

V="v0.3.11"
NAME=f"ai-commander-{V}-linux-x86_64-server.tar.gz"
KEY=f"cloud/{V}/packages/{NAME}"
DATA=b"synthetic archive fixture"
ENDPOINT="https://"+"1"*32+".r2.cloudflarestorage.com"
BUCKET="ai-commander"

def refuses(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("unexpected mirror acceptance")

assert mirror.cloud_object_key(V,NAME)==KEY
for version in ("v0.3.9","v0.3.10"):
    refuses(lambda:mirror.cloud_object_key(version,f"ai-commander-{version}-linux-x86_64-server.tar.gz"))
refuses(lambda:mirror.cloud_object_key(V,f"ai-commander-{V}-linux-x86_64-agent.tar.gz"))
refuses(lambda:mirror.cloud_object_key(V,"../"+NAME))

# Isolated mirror writer tests use a synthetic verified manifest result; real
# signing verification remains independently covered by test_cloud_release.py.
with tempfile.TemporaryDirectory() as td:
    root=pathlib.Path(td)
    (root/NAME).write_bytes(DATA)
    manifest={"version":V,"packages":[{"name":NAME}],"cloud_image":"synthetic"}
    (root/"release-manifest.json").write_text(json.dumps(manifest))
    for mode in ("created","exists-identical","exists-different","bad-sha","write-error"):
        calls=[]
        def request(endpoint, operation, *args):
            assert endpoint==ENDPOINT
            assert args[args.index("--key")+1]==KEY
            assert args[args.index("--bucket")+1]==BUCKET
            calls.append(operation)
            if operation=="put-object":
                assert args[args.index("--if-none-match")+1]=="*"
                assert pathlib.Path(args[args.index("--body")+1]).read_bytes()==DATA
                assert args[args.index("--metadata")+1]=="sha256="+digest(DATA)
                return SimpleNamespace(returncode=0 if mode=="created" else 1,
                                       stderr="Forbidden" if mode=="write-error" else "PreconditionFailed")
            assert operation=="get-object"
            pathlib.Path(args[-1]).write_bytes(b"altered" if mode=="exists-different" else DATA)
            return SimpleNamespace(returncode=0,stdout=json.dumps({"Metadata":{"sha256":"f"*64 if mode=="bad-sha" else digest(DATA)}}))
        with patch.object(mirror,"public_key",return_value=b"synthetic"),patch.object(mirror,"verify",return_value=manifest):
            action=lambda:mirror.upload(root,"synthetic",ENDPOINT,BUCKET,request)
            if mode in ("created","exists-identical"):
                action()
            else:
                refuses(action)
        assert calls==(["put-object"] if mode=="write-error" else ["put-object","get-object"])
print("PASS component Cloud mirror key only, history preserved, conditional writes and immutable readback")
