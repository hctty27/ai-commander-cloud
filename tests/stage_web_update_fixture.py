"""Disposable CI build only. Sign synthetic non-executable bytes and use
loopback HTTPS. No release keys, live hosts, updater processes or installer.
This modifies only the untracked archive under RUNNER_TEMP.
"""
import base64
import io
import tarfile
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
import tempfile


def openssl(*args):
    return subprocess.check_output(['openssl', *map(str, args)])


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def pin(data):
    return {'size':len(data), 'sha256':hashlib.sha256(data).hexdigest()}


def one(source, old, new):
    assert source.count(old)==1, old
    return source.replace(old,new)


base=Path.cwd().resolve()
assert os.environ.get('GITHUB_ACTIONS')=='true'
assert base.is_relative_to(Path(os.environ['RUNNER_TEMP']).resolve()) and not (base/'.git').exists()
hot=os.environ.get('AIC_COMPONENT_RELEASE_FIXTURE')=='hot'
component=os.environ.get('AIC_COMPONENT_RELEASE_FIXTURE') in ('1','hot')
version='v0.3.12' if hot else ('v0.3.11' if component else 'v0.3.1')
sequence=6291468 if hot else (6291467 if component else 2)
manifest_path=f'{version}/manifest/linux' if component else 'official-release.json'
web=base/'public/install'
web.mkdir(parents=True)
parts={name:b'fixture' for name in ('agent','device-install.md','BUILD-INFO.txt','LICENSE','PREVIEW-NOTES.md','install-linux.sh')}
parts['SHA256SUMS']=''.join(hashlib.sha256(v).hexdigest()+'  '+k+'\n' for k,v in parts.items()).encode()
stream=io.BytesIO()
with tarfile.open(fileobj=stream, mode='w:gz',format=tarfile.USTAR_FORMAT) as package:
    for name, content in parts.items():
        header=tarfile.TarInfo(name)
        header.size=len(content)
        package.addfile(header,io.BytesIO(content))
archive=stream.getvalue()
path=web/f'{version}/packages/ai-commander-{version}-linux-x86_64-agent.tar.gz'
path.parent.mkdir(parents=True)
path.write_bytes(archive)
with tempfile.TemporaryDirectory() as tmp:
    secret=Path(tmp)/'key'
    openssl('genpkey','-algorithm','ED25519','-out',secret)
    pub=openssl('pkey','-in',secret,'-pubout','-outform','DER')[-32:]
    now=int(time.time())
    payload=json.dumps(dict(manifest_version=1,publisher_key_id=hashlib.sha256(pub).hexdigest(),
        version=version,sequence=sequence,published_at=now-10,expires_at=now+3600,artifacts=[
            dict(platform='linux',arch='x86_64',archive=pin(archive),agent=pin(b'fixture'),tray=None,boot_helper=None)
        ]),separators=(',',':')).encode()
    message=Path(tmp)/'message'
    message.write_bytes(b'AI-COMMANDER/official-release-manifest/v1\0'+payload)
    sig=openssl('pkeyutl','-sign','-rawin','-inkey',secret,'-in',message)
    (web/manifest_path).parent.mkdir(parents=True,exist_ok=True)
    (web/manifest_path).write_text(json.dumps(dict(payload=b64(payload),signature=b64(sig))))
    if hot:
        def bundle(platform, v):
            seq=6291456+int(v.rsplit('.',1)[1])
            root=base/'components'/platform/v
            archive_name=f'ai-commander-{v}-'+('linux-x86_64-agent.tar.gz' if platform=='linux' else 'windows-x64-agent.zip')
            artifact=dict(platform=platform,arch='x86_64',archive=pin(archive),agent=pin(b'fixture'),tray=None,boot_helper=None)
            if platform=='windows':
                artifact.update(tray=pin(b'tray'),boot_helper=pin(b'helper'))
            body=json.dumps(dict(manifest_version=1,publisher_key_id=hashlib.sha256(pub).hexdigest(),version=v,sequence=seq,published_at=now-10,expires_at=now+3600,artifacts=[artifact]),separators=(',',':')).encode()
            message.write_bytes(b'AI-COMMANDER/official-release-manifest/v1\0'+body)
            signed=json.dumps(dict(payload=b64(body),signature=b64(openssl('pkeyutl','-sign','-rawin','-inkey',secret,'-in',message)))).encode()
            entries={f'packages/{archive_name}':archive,'official-release.json':signed}
            # Channel archive_name is packages/...
            if platform=='linux':
                entries[f'versions/{v}/linux.sh']=b'#!/bin/sh\ntrue\n'
            else:
                entries[f'versions/{v}/windows.ps1']=b'& {\nWrite-Host Test\n}\n'
                entries[f'versions/{v}/windows-repair.ps1']=b'& {\nWrite-Host Test\n} -RepairStartup\n'
            for name,data in entries.items():
                f=root/name; f.parent.mkdir(parents=True,exist_ok=True); f.write_bytes(data)
            idx=json.dumps(dict(format=1,version=v,files={name:pin(data) for name,data in entries.items()})).encode()
            (root/'index.json').write_bytes(idx)
            message.write_bytes(b'AI-COMMANDER/release-channel-index/v1\0'+idx)
            (root/'index.sig').write_bytes(openssl('pkeyutl','-sign','-rawin','-inkey',secret,'-in',message))
            if platform=='linux':
                static=web/v/'manifest/linux'; static.parent.mkdir(parents=True,exist_ok=True); static.write_bytes(signed)
                static=web/v/'packages'/archive_name; static.parent.mkdir(parents=True,exist_ok=True); static.write_bytes(archive)
        for platform in ('linux','windows'):
            for v in ('v0.3.11','v0.3.12'):
                bundle(platform,v)
            (base/'components'/platform/'active').write_text('v0.3.11\n')
        bundle('linux','v0.3.13')
openssl('req','-newkey','rsa:2048','-nodes','-x509','-days','1','-subj','/CN=localhost',
        '-addext','subjectAltName=DNS:localhost','-addext','basicConstraints=critical,CA:FALSE',
        '-keyout','tls-key.pem','-out','tls-cert.pem')
cloud=base/'cloud/src/web_update.rs'
if hot:
    cloud.write_text(one(cloud.read_text(),'ai_commander_protocol::official_update::PUBLISHER_PUBLIC_KEY;',str(list(pub))+';'))
else:
    cloud.write_text(one(cloud.read_text(), 'const RELEASE: Option<(&[u8; 32], &[u8])> = None;',
    'const RELEASE: Option<(&[u8; 32], &[u8])> = Some((&'+str(list(pub))+', include_bytes!("../../public/install/'+manifest_path+'")));'))
agent=base/'agent/src/web_update.rs'
raw=one(agent.read_text(),"""const POLICY: Option<Policy> = Some(Policy {
    key: PUBLISHER_PUBLIC_KEY,
    sequence_floor: durable_sequence_floor,
    handoff: stage_verified_handoff,
});""","""
const POLICY: Option<Policy> = Some(Policy {
    key: PUBLIC_KEY,
    sequence_floor: |_,_| Some(1),
    handoff: |local,pair,permit,release,archive| {
        ensure!(archive.agent==b"fixture" && archive.boot_helper.is_none() && archive.tray.is_none(), "wrong archive");
        ensure!(permit.intent().device_id==pair.device_id() && release.sequence()==EXPECTED_SEQUENCE,"wrong grant");
        let output=local.cwd().parent().unwrap().join("handoff");
        ensure!(!output.exists(),"duplicate delivery");
        std::fs::write(output,permit.intent().request_id.to_string())?;
        Ok(())
    },
});
""".replace('PUBLIC_KEY',str(list(pub))).replace('EXPECTED_SEQUENCE',str(sequence)))
raw=one(raw,'local.relay_origin() != OFFICIAL_ORIGIN','!local.relay_origin().starts_with("https://localhost:")')
raw=one(raw,'{OFFICIAL_ORIGIN}{path}','https://localhost:18443{path}')
raw=one(raw,'.https_only(true)','.https_only(true).no_proxy().add_root_certificate(reqwest::Certificate::from_pem(include_bytes!("../../tls-cert.pem"))?)')
agent.write_text(raw)
if os.environ.get('AIC_TEST_SIGNED_BUSY')=='1':
    # Only the untracked isolated synthetic fixture may model native exit
    # after the inert exact handoff marker. No real update journal or
    # install mutation is created; old signed fixtures remain unchanged.
    assert component and not hot
    runtime=base/'agent/src/full_runtime_client.rs'
    marker='.is_some_and(|prefix| crate::auto_update::has_pending_update(prefix))'
    runtime.write_text(one(runtime.read_text(),marker,marker+' || local.cwd().parent().is_some_and(|parent| std::fs::read_to_string(parent.join("handoff")).is_ok_and(|value| value == intent.request_id.to_string()))'))
