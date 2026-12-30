#!/usr/bin/env python3
"""Stage an exact signed historical server for mixed-version synthetic CI."""
import hashlib
import json
import pathlib
import subprocess
import sys
import tarfile
import tempfile

from activate_agent import verify_signature

BASE = 'https://github.com/hctty27/ai-commander-cloud/releases/download/cloud-v0.5.0/'
PACKAGE = 'ai-commander-v0.5.0-linux-x86_64-server.tar.gz'
ARCHIVE_SHA = 'f33ff46728994e04e7bfc665237c46a93bc29c5351d544b9067c08df07c76e14'
COMMIT = '84bcaeacdfaed6a9e7cf34eb31b4ce59f08c586a'
TREE = 'a294170e5f3115a834a7374eca433ff6be81437b'
KEY = bytes.fromhex('b8a71258eca5a2e9e49a66c293096aff1a27e8a98a98ba6a33cab5fccb97c579')
IMAGE = 'ghcr.io/hctty27/ai-commander-cloud@sha256:00feb2717e4185310155ae489641c8e590fb342070303cdab4d38ded2c1d7be8'

def sha(data):
    return hashlib.sha256(data).hexdigest()

def main(dest):
    assert not dest.exists() and not dest.is_symlink()
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        for name, limit in (('release-manifest.json', 1024 * 1024), ('cloud-release.sig', 128), (PACKAGE, 128 * 1024 * 1024)):
            subprocess.run(['curl','--fail','--silent','--show-error','--location','--proto','=https','--proto-redir','=https',
                            '--retry','3','--retry-delay','1','--retry-max-time','240',
                            '--connect-timeout','30','--max-time','180','--max-filesize',str(limit),
                            '--output',str(root/name),BASE+name],check=True)
            assert 0 < (root/name).stat().st_size <= limit
        raw = (root/'release-manifest.json').read_bytes()
        verify_signature(raw,(root/'cloud-release.sig').read_bytes(),KEY,b'AI-COMMANDER/cloud-component-manifest/v1\0')
        manifest = json.loads(raw)
        assert manifest['component']=='cloud' and manifest['version']=='v0.5.0' and manifest['tag']=='cloud-v0.5.0'
        assert manifest['published'] is True and manifest['source_commit']==COMMIT and manifest['source_tree']==TREE
        assert manifest['publisher_public_key_id']==sha(KEY) and manifest['cloud_image']==IMAGE
        record, = manifest['packages']
        archive = root/PACKAGE
        assert record['name']==PACKAGE and record['size']==archive.stat().st_size
        assert record['sha256']==ARCHIVE_SHA==sha(archive.read_bytes())
        # Avoid tar.extract: only exact signed regular members, bounded sizes.
        with tarfile.open(archive,'r:gz') as package:
            entries=package.getmembers()
            assert len(entries)==len({entry.name for entry in entries})==len(record['members'])+1
            assert {entry.name for entry in entries}==set(record['members'])|{'SHA256SUMS'}==set(record['member_sizes'])
            contents={}
            for entry in entries:
                assert entry.isfile() and '/' not in entry.name and '\\' not in entry.name
                assert entry.name not in ('.','..') and 0<=entry.size==record['member_sizes'][entry.name]<=128*1024*1024
                f=package.extractfile(entry); assert f is not None
                data=f.read();assert len(data)==entry.size
                if entry.name!='SHA256SUMS':assert sha(data)==record['members'][entry.name]
                contents[entry.name]=data
        assert contents.pop('SHA256SUMS')==''.join(f'{sha(contents[n])}  {n}\n' for n in sorted(contents)).encode('ascii')
        info=dict(line.split('=',1) for line in contents['BUILD-INFO.txt'].decode().splitlines())
        assert info['source_commit']==COMMIT and info['source_tree']==TREE and info['version']=='v0.5.0'
        assert contents['server'][:6]==b'\x7fELF\x02\x01' and contents['server'][18:20]==b'\x3e\x00'
        with dest.open('xb') as f:f.write(contents['server'])
        dest.chmod(0o500)
        print('Verified historical Cloud v0.5.0 signed release archive and exact server member SHA256',sha(contents['server']),flush=True)

if __name__=='__main__':
    assert len(sys.argv)==2
    main(pathlib.Path(sys.argv[1]))
