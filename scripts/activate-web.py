#!/usr/bin/env python3
"""Stage and atomically switch an independently signed Cloud Web dashboard.

Works with Python 3.10+ and OpenSSL 3; no Cloud or Agent restart is required.
Keep the same trusted public signing key configured on every Cloud node.
"""
import argparse, fcntl, hashlib, io, json, os, pathlib, re, shutil, stat, subprocess, tarfile, tempfile

DOMAIN = b'AI-COMMANDER/web-component-manifest/v1\0'
SPKI = bytes.fromhex('302a300506032b6570032100')
MAX_FILE = 16 * 1024 * 1024
MAX_BUNDLE = 32 * 1024 * 1024
API_CONTRACT = 1
VERSION = re.compile(r'v(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})')
HEX = re.compile(r'[a-f0-9]{64}')
ASSET = re.compile(r'assets/(commander-icon|theme-init|dashboard)\.([a-f0-9]{64})\.(svg|js|css)')
ASSET_TYPES = {('commander-icon','svg'):'image/svg+xml',('theme-init','js'):'text/javascript; charset=utf-8',('dashboard','js'):'text/javascript; charset=utf-8',('dashboard','css'):'text/css; charset=utf-8'}
def need(value, message):
    if not value: raise ValueError(message)
def digest(data):return hashlib.sha256(data).hexdigest()
def pin(data):return {'size':len(data),'sha256':digest(data)}
def read(path, limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and 0<st.st_size<=limit,'invalid release file')
        data=f.read(limit+1)
        need(len(data)==st.st_size,'release file changed')
        return data
def verify_signature(raw,sig,key):
    need(len(sig)==64 and len(key)==32,'invalid signature/key')
    with tempfile.TemporaryDirectory(prefix='aic-web-signature-') as td:
        p=pathlib.Path(td)
        for name,data in [('pub',SPKI+key),('message',DOMAIN+raw),('sig',sig)]: (p/name).write_bytes(data)
        subprocess.run(['openssl','pkeyutl','-verify','-pubin','-inkey',str(p/'pub'),'-keyform','DER','-rawin','-in',str(p/'message'),'-sigfile',str(p/'sig')],check=True,capture_output=True)
def parse_release(raw,sig,key):
    verify_signature(raw,sig,key)
    release=json.loads(raw)
    version=release.get('version','')
    need(VERSION.fullmatch(version) and release['component']=='web' and release['tag']=='web-'+version and release['published'] is True
        and release['publisher_public_key_id']==digest(key) and release['api_contract']==API_CONTRACT,'incompatible Web release')
    need(re.fullmatch(r'[a-f0-9]{40}',release['source_commit']) and re.fullmatch(r'[a-f0-9]{40}',release['source_tree']) and release['build_ci_run']>0,'invalid Web source identity')
    package=release['package']
    need(package['name']==f'ai-commander-web-{version}.tar.gz' and HEX.fullmatch(package['sha256']) and 0<package['size']<=MAX_BUNDLE,'invalid Web package')
    need(len(release['members'])==7,'invalid Web member count')
    return release
def verify_members(files,release):
    need(set(files)==set(release['members']) and {name:pin(data) for name,data in files.items()}==release['members'],'Web member integrity mismatch')
    need(sum(map(len,files.values()))<=MAX_BUNDLE,'Web release too large')
    static=json.loads(files['manifest.json'])
    need(static['format']==1 and static['version']==release['version'] and static['api_contract']==API_CONTRACT and static['same_origin_config']=='/assets/dashboard-config.js' and len(static['assets'])==4,'incompatible Web static manifest')
    need(static['index']=={'path':'/index.html',**pin(files['index.html'])},'Web index pin mismatch')
    expected={'index.html','manifest.json','_headers'}
    categories=set()
    for asset in static['assets']:
        name=asset['path'].removeprefix('/')
        m=ASSET.fullmatch(name)
        need(m and asset['path']=='/'+name and (m[1],m[3]) in ASSET_TYPES and asset['content_type']==ASSET_TYPES[m[1],m[3]] and asset['sha256']==m[2] and name not in expected,'invalid Web asset')
        need(name in files and pin(files[name])=={'size':asset['size'],'sha256':asset['sha256']},'Web asset metadata mismatch')
        categories.add((m[1],m[3]));expected.add(name)
    need(categories==set(ASSET_TYPES) and expected==set(files),'unexpected Web members')
def read_distribution(dist,key):
    raw=read(dist/'web-release-manifest.json',128*1024)
    sig=read(dist/'web-release.sig',64)
    release=parse_release(raw,sig,key)
    name=release['package']['name']
    archive=read(dist/name,MAX_BUNDLE)
    need({'name':name,**pin(archive)}==release['package'],'Web archive integrity mismatch')
    sums={}
    for line in read(dist/'SHA256SUMS',4096).decode().splitlines():
        m=re.fullmatch(r'([a-f0-9]{64})  ([A-Za-z0-9._-]+)',line)
        need(m and m[2] not in sums,'invalid Web checksums')
        sums[m[2]]=m[1]
    need(sums=={name:digest(archive),'web-release-manifest.json':digest(raw),'web-release.sig':digest(sig)},'Web checksum mismatch')
    files={};total=0
    with tarfile.open(fileobj=io.BytesIO(archive),mode='r:gz') as tar:
        for item in tar:
            need(len(files)<7 and item.isfile() and item.name not in files and 0<item.size<=MAX_FILE
                and (item.name in ('index.html','manifest.json','_headers') or ASSET.fullmatch(item.name)),'invalid Web archive member')
            total+=item.size;need(total<=MAX_BUNDLE,'Web release too large')
            with tar.extractfile(item) as source:data=source.read(item.size+1)
            need(len(data)==item.size,'truncated Web member')
            files[item.name]=data
    verify_members(files,release)
    return release,raw,sig,files
def trusted_dir(path):
    st=path.lstat()
    need(stat.S_ISDIR(st.st_mode) and not st.st_mode&0o022 and st.st_uid in (0,os.geteuid()) and path.resolve()==path,'Web directory must be canonical and owner-controlled')
def read_selected(root,version,key):
    need(VERSION.fullmatch(version),'invalid Web version selection')
    directory=root/'releases'/version
    trusted_dir(directory);trusted_dir(directory/'assets')
    raw=read(directory/'web-release-manifest.json',128*1024)
    sig=read(directory/'web-release.sig',64)
    release=parse_release(raw,sig,key)
    need(release['version']==version,'wrong stored release version')
    files={}
    for name in release['members']:
        need(name in ('index.html','manifest.json','_headers') or ASSET.fullmatch(name),'invalid stored member')
        files[name]=read(directory/name,MAX_FILE)
    verify_members(files,release)
    return raw,sig
def sync_dir(directory):
    fd=os.open(directory,os.O_DIRECTORY|os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)
def write_file(path,data):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
    with os.fdopen(fd,'wb') as f:
        f.write(data);f.flush();os.fsync(f.fileno())
def pointer(root):
    path=root/'active.json'
    if not path.exists():return {'active':None,'previous':None}
    value=json.loads(read(path,4096))
    need(set(value)=={'active','previous'} and all(v is None or VERSION.fullmatch(v) for v in value.values())
        and (value['active'] is None or value['active']!=value['previous']),'invalid active Web pointer')
    return value
def switch(root,active,previous):
    value={'active':active,'previous':previous}
    fd,tmp=tempfile.mkstemp(prefix='.active-',dir=root)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),0o644)
            f.write((json.dumps(value,sort_keys=True)+'\n').encode());f.flush();os.fsync(f.fileno())
        os.replace(tmp,root/'active.json')
        sync_dir(root)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
def activate(root,dist,key):
    release,raw,sig,files=read_distribution(dist,key)
    version=release['version']
    target=root/'releases'/version
    if target.exists():
        need(read_selected(root,version,key)==(raw,sig),'immutable Web version already exists with different bytes')
    else:
        stage=pathlib.Path(tempfile.mkdtemp(prefix='.stage-',dir=root/'releases'))
        try:
            stage.chmod(0o755)
            (stage/'assets').mkdir(mode=0o755)
            for name,data in {**files,'web-release-manifest.json':raw,'web-release.sig':sig}.items():write_file(stage/name,data)
            sync_dir(stage/'assets');sync_dir(stage)
            os.rename(stage,target);sync_dir(root/'releases')
        finally:
            if stage.exists():shutil.rmtree(stage)
    read_selected(root,version,key)
    prior=pointer(root)
    if prior['active']==version:return prior
    if prior['active']:read_selected(root,prior['active'],key)
    switch(root,version,prior['active'])
    return pointer(root)
def rollback(root,key):
    prior=pointer(root)
    if prior['previous']:read_selected(root,prior['previous'],key)
    current=prior['active']
    if current:
        try:read_selected(root,current,key)
        except (ValueError, OSError, subprocess.CalledProcessError):current=None
    switch(root,prior['previous'],current)
    return pointer(root)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('activate','rollback','status'))
    p.add_argument('--root',required=True,type=pathlib.Path)
    p.add_argument('--public-key',required=True)
    p.add_argument('--dist',type=pathlib.Path)
    args=p.parse_args()
    need(HEX.fullmatch(args.public_key),'invalid Web signing public key')
    root=args.root;need(root.is_absolute(),'Web release root must be absolute')
    root.mkdir(mode=0o755,parents=True,exist_ok=True);trusted_dir(root)
    (root/'releases').mkdir(mode=0o755,exist_ok=True);trusted_dir(root/'releases')
    fd=os.open(root/'.activate.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        key=bytes.fromhex(args.public_key)
        if args.action=='activate':
            need(args.dist is not None,'activate requires --dist')
            value=activate(root,args.dist,key)
        elif args.action=='rollback':value=rollback(root,key)
        else:value=pointer(root)
        print(json.dumps(value,sort_keys=True))
if __name__=='__main__':main()
