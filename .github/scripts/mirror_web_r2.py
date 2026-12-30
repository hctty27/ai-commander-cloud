#!/usr/bin/env python3
"""Create-only mirror of independently signed Web release artifacts."""
import json,os,pathlib,re,sys,tempfile
from activate_agent import digest,require
from cloud_release import public_key
from mirror_cloud_r2 import aws
from web_release import verify

def object_key(version,name):
    require(re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+',version),'invalid Web release version')
    if name==f'ai-commander-web-{version}.tar.gz':
        return f'web/{version}/packages/{name}'
    require(name in ('web-release-manifest.json','web-release.sig','SHA256SUMS'),'foreign Web release member')
    return f'web/{version}/{name}'

def upload(dist,key,endpoint,bucket,request=aws):
    release=verify(dist,public_key(key),True)
    require(re.fullmatch(r'https://[0-9a-f]{32}\.r2\.cloudflarestorage\.com',endpoint),'invalid R2 endpoint')
    require(re.fullmatch(r'[a-z0-9][a-z0-9-]{1,61}[a-z0-9]',bucket),'invalid R2 bucket')
    version=release['version']
    for name in (release['package']['name'],'web-release.sig','SHA256SUMS','web-release-manifest.json'):
        path=dist/name;data=path.read_bytes();obj=object_key(version,name)
        with tempfile.TemporaryDirectory() as td:
            target=pathlib.Path(td)/'verified'
            put=request(endpoint,'put-object','--bucket',bucket,'--key',obj,'--body',str(path),'--if-none-match','*','--content-type','application/octet-stream','--metadata','sha256='+digest(data))
            if put.returncode:
                require('PreconditionFailed' in put.stderr or 'ObjectLockedByBucketPolicy' in put.stderr,'Web R2 create-only upload failed')
            get=request(endpoint,'get-object','--bucket',bucket,'--key',obj,str(target))
            require(get.returncode==0 and target.read_bytes()==data,'Web R2 object differs; refusing overwrite')
            require(json.loads(get.stdout).get('Metadata',{}).get('sha256')==digest(data),'Web R2 SHA metadata differs')
            print('Verified immutable Web R2 object:',obj)

if __name__=='__main__':
    upload(pathlib.Path(sys.argv[1]),os.environ['AIC_CLOUD_RELEASE_PUBLIC_KEY_HEX'],os.environ['AIC_CLOUD_R2_ENDPOINT'],os.environ['AIC_CLOUD_R2_BUCKET'])
