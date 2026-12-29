#!/usr/bin/env python3
"""Standalone Cloud version checks and signed manifest. Never uses the Agent private key."""
import argparse, hashlib, json, os, pathlib, re, subprocess, tomllib
from activate_agent import PUBLISHER, digest, numbers, pin, require, sequence, sign, verify_signature, openssl
ROOT=pathlib.Path(__file__).resolve().parents[2]
DOMAIN=b"AI-COMMANDER/cloud-component-manifest/v1\0"
MIN_VERSION="v0.3.10"
PROTOCOL_REPO="https://github.com/hctty27/ai-commander.git"
IMAGE_RE=r"ghcr\.io/[a-z0-9_.-]+/ai-commander-cloud@sha256:[a-f0-9]{64}"
def git(*args):
    return subprocess.check_output(["git","-C",str(ROOT),*args],text=True).strip()
def version():
    p=ROOT/"cloud"
    raw=(p/"release.version").read_text()
    v=raw.strip()
    require(raw==v+"\n" and numbers(v)>=numbers(MIN_VERSION),"invalid Cloud version")
    m=tomllib.loads((p/"Cargo.toml").read_text())
    dep=m["dependencies"]["ai-commander-protocol"]
    rev=dep["rev"]
    require(dep["git"]==PROTOCOL_REPO and re.fullmatch("[0-9a-f]{40}",rev),"protocol must be exact public git pin")
    pkgs=tomllib.loads((p/"Cargo.lock").read_text())["package"]
    local=[x for x in pkgs if "source" not in x]
    proto=[x for x in pkgs if x["name"]=="ai-commander-protocol"]
    require(len(local)==1 and local[0]["name"]==m["package"]["name"]=="ai-commander-cloud" and local[0]["version"]==m["package"]["version"],"Cloud lock mismatch")
    require(len(proto)==1 and proto[0]["source"]==f"git+{PROTOCOL_REPO}?rev={rev}#{rev}","protocol lock mismatch")
    return v,rev
def public_key(text):
    require(re.fullmatch("[0-9a-f]{64}",text or ""), "Cloud release public key must be 32 lowercase hex bytes")
    value=bytes.fromhex(text)
    require(value!=PUBLISHER,"Cloud key must be distinct from Agent publisher")
    return value
def verify(dist,public,published,image=None):
    v,rev=version()
    package=f"ai-commander-{v}-linux-x86_64-server.tar.gz"
    expected={package,"release-manifest.json","cloud-release.sig"}
    sums={}
    for line in (dist/"SHA256SUMS").read_text().splitlines():
        m=re.fullmatch(r"([a-f0-9]{64})  ([A-Za-z0-9.+_-]+)",line)
        require(m and m[2] in expected and m[2] not in sums,"invalid checksums")
        sums[m[2]]=m[1]
    require(set(sums)==expected,"incomplete checksums")
    for name,h in sums.items():
        p=dist/name
        require(p.is_file() and not p.is_symlink() and 0<p.stat().st_size<=128*1024*1024 and digest(p.read_bytes())==h,"checksum mismatch")
    raw=(dist/"release-manifest.json").read_bytes()
    verify_signature(raw,(dist/"cloud-release.sig").read_bytes(),public,DOMAIN)
    m=json.loads(raw)
    require(m["tag"]=="cloud-"+v and m["component"]=="cloud" and m["version"]==v and m["published"] is published and m["sequence"]==sequence(v) and m["publisher_public_key_id"]==digest(public),"manifest identity mismatch")
    require(m["source_commit"]==git("rev-parse","HEAD") and m["source_tree"]==git("rev-parse","HEAD:cloud") and m["protocol_revision"]==rev,"manifest provenance mismatch")
    require(len(m["packages"])==1 and m["packages"][0]["name"]==package and pin((dist/package).read_bytes())=={k:m["packages"][0][k] for k in ("size","sha256")},"package pin mismatch")
    if published:
        require(re.fullmatch(IMAGE_RE,m.get("cloud_image","")) and m["cloud_image"]==image,"immutable Cloud digest mismatch")
    return m
def assemble(dist,key,public,published,image,run):
    v,rev=version()
    record=json.loads((dist/"linux-server.record.json").read_text())
    name=f"ai-commander-{v}-linux-x86_64-server.tar.gz"
    require(record["version"]==v and record["name"]==name and record["platform"]=="linux-x86_64-musl" and record["source_commit"]==git("rev-parse","HEAD") and record["source_tree"]==git("rev-parse","HEAD:cloud") and record["validated_ci_run"]==int(run),"verified archive provenance mismatch")
    require(pin((dist/name).read_bytes())=={k:record[k] for k in ("size","sha256")},"verified archive integrity mismatch")
    require(openssl("pkey","-in",key,"-pubout","-outform","DER")[-32:]==public,"Cloud signing key mismatch")
    body={"component":"cloud","version":v,"tag":"cloud-"+v,"source_commit":record["source_commit"],"source_tree":record["source_tree"],"protocol_repository":PROTOCOL_REPO,"protocol_revision":rev,"build_ci_run":int(run),"integration_ci_run":int(run),"sequence":sequence(v),"published":published,"publisher_public_key_id":digest(public),"installer_channel_activated":False,"packages":[{k:record[k] for k in ("name","size","sha256","members","member_sizes")}]}
    if published:
        require(re.fullmatch(IMAGE_RE,image or ""),"published Cloud digest missing")
        body["cloud_image"]=image
    p=dist/"release-manifest.json"
    p.write_text(json.dumps(body,sort_keys=True,indent=2)+"\n")
    (dist/"cloud-release.sig").write_bytes(sign(p.read_bytes(),key,DOMAIN))
    (dist/"SHA256SUMS").write_text("".join(f"{digest((dist/n).read_bytes())}  {n}\n" for n in sorted((name,p.name,"cloud-release.sig"))))
    verify(dist,public,published,image)
if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="cmd",required=True)
    check=sub.add_parser("check");check.add_argument("--tag")
    for command in ("assemble","verify"):
        x=sub.add_parser(command);x.add_argument("--dist",type=pathlib.Path,required=True);x.add_argument("--public-key",required=True);x.add_argument("--published",action="store_true");x.add_argument("--image")
        if command=="assemble":x.add_argument("--key",type=pathlib.Path,required=True);x.add_argument("--run",required=True)
    a=parser.parse_args()
    if a.cmd=="check":
        v,_=version()
        if a.tag:require(a.tag=="cloud-"+v and numbers(v)>numbers(MIN_VERSION),"new Cloud release must advance the imported v0.3.10")
        print(v)
    elif a.cmd=="assemble":assemble(a.dist,a.key,public_key(a.public_key),a.published,a.image,a.run)
    else:verify(a.dist,public_key(a.public_key),a.published,a.image)
