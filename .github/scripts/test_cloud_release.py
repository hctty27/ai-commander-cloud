"""Synthetic Cloud signing regression; no production keys, images or network."""
import json,pathlib,tempfile
from cloud_release import assemble,verify,public_key,git,version
from activate_agent import digest,openssl,PUBLISHER
v,_=version()
name=f"ai-commander-{v}-linux-x86_64-server.tar.gz"
def rejects(fn):
    try:fn()
    except (ValueError,RuntimeError):return
    except Exception as e:
        import subprocess
        if isinstance(e,subprocess.CalledProcessError):return
        raise
    raise AssertionError("unexpected validation success")
with tempfile.TemporaryDirectory() as td:
    root=pathlib.Path(td)
    key=root/"ephemeral"
    openssl("genpkey","-algorithm","ED25519","-out",key)
    pub=public_key(openssl("pkey","-in",key,"-pubout","-outform","DER")[-32:].hex())
    data=b"synthetic proof bytes only"
    (root/name).write_bytes(data)
    record={"version":v,"name":name,"platform":"linux-x86_64-musl","source_commit":git("rev-parse","HEAD"),"source_tree":git("rev-parse","HEAD^{tree}"),"validated_ci_run":1,"sha256":digest(data),"size":len(data),"members":{"server":digest(data)},"member_sizes":{"server":len(data)}}
    (root/"linux-server.record.json").write_text(json.dumps(record))
    assemble(root,key,pub,False,None,"1")
    assert verify(root,pub,False)["published"] is False
    rejects(lambda:public_key(PUBLISHER.hex()))
    rejects(lambda:verify(root,pub,True))
    (root/name).write_bytes(b"different")
    rejects(lambda:verify(root,pub,False))
print("PASS independent Cloud signature, provenance, package pin and publisher separation")
