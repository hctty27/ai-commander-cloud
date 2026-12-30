"""Prove Web mirror keys and create-only verified readback without credentials."""
import json,pathlib,tempfile
from types import SimpleNamespace
from unittest.mock import patch
import mirror_web_r2 as mirror
from activate_agent import digest

V='v0.5.0'
P=f'ai-commander-web-{V}.tar.gz'
NAMES=(P,'web-release.sig','SHA256SUMS','web-release-manifest.json')
ENDPOINT='https://'+'1'*32+'.r2.cloudflarestorage.com'
def refuses(fn):
    try:fn()
    except ValueError:return
    raise AssertionError('unexpected Web R2 acceptance')
assert mirror.object_key(V,P)==f'web/{V}/packages/{P}'
assert mirror.object_key(V,'web-release.sig')==f'web/{V}/web-release.sig'
refuses(lambda:mirror.object_key(V,'../'+P))
refuses(lambda:mirror.object_key(V,'ai-commander-v0.5.0-linux-x86_64-server.tar.gz'))
with tempfile.TemporaryDirectory() as td:
    dist=pathlib.Path(td)
    by_key={}
    for name in NAMES:
        data=('synthetic '+name).encode()
        (dist/name).write_bytes(data)
        by_key[mirror.object_key(V,name)]=data
    for mode in ('created','exists-identical','exists-different','bad-sha','write-error'):
        calls=[]
        def request(endpoint,operation,*args):
            assert endpoint==ENDPOINT and args[args.index('--bucket')+1]=='ai-commander'
            key=args[args.index('--key')+1];data=by_key[key];calls.append((operation,key))
            if operation=='put-object':
                assert args[args.index('--if-none-match')+1]=='*'
                assert pathlib.Path(args[args.index('--body')+1]).read_bytes()==data
                assert args[args.index('--metadata')+1]=='sha256='+digest(data)
                return SimpleNamespace(returncode=0 if mode=='created' else 1,stderr='Forbidden' if mode=='write-error' else 'PreconditionFailed')
            pathlib.Path(args[-1]).write_bytes(b'wrong' if mode=='exists-different' else data)
            return SimpleNamespace(returncode=0,stdout=json.dumps({'Metadata':{'sha256':'f'*64 if mode=='bad-sha' else digest(data)}}))
        with patch.object(mirror,'public_key',return_value=b'synthetic'),patch.object(mirror,'verify',return_value={'version':V,'package':{'name':P}}):
            go=lambda:mirror.upload(dist,'synthetic',ENDPOINT,'ai-commander',request)
            if mode in ('created','exists-identical'):
                go()
                assert calls==[(action,mirror.object_key(V,name)) for name in NAMES for action in ('put-object','get-object')]
            else:
                refuses(go)
                assert len(calls)==(1 if mode=='write-error' else 2)
print('PASS Web R2 independent immutable release keys and exact readback')
