"""Actual named HTTPS Web activation/rollback without restarting Cloud."""
import base64,gzip,hashlib,io,json,os,pathlib,subprocess,tarfile,time

ROOT=pathlib.Path(__file__).resolve().parents[1]
DOMAIN=b'AI-COMMANDER/web-component-manifest/v1\0'
def sha(data):return hashlib.sha256(data).hexdigest()
def pin(data):return {'sha256':sha(data),'size':len(data)}
def run(*args,check=True,**kw):
    return subprocess.run([str(a) for a in args],check=check,capture_output=True,**kw)
def setup(root):
    signed=root/'web-fixtures';signed.mkdir(mode=0o700)
    key=signed/'private.pem'
    run('openssl','genpkey','-algorithm','ED25519','-out',key);key.chmod(0o600)
    public=run('openssl','pkey','-in',key,'-pubout','-outform','DER').stdout[-32:]
    static=signed/'static'
    run('node',ROOT/'frontend/scripts/package-static.mjs',static)
    source={p.relative_to(static).as_posix():p.read_bytes() for p in static.rglob('*') if p.is_file()}
    commit=run('git','-C',ROOT,'rev-parse','HEAD').stdout.decode().strip()
    tree=run('git','-C',ROOT,'rev-parse','HEAD^{tree}').stdout.decode().strip()
    def release(version,contract=1):
        files=dict(source)
        manifest=json.loads(files['manifest.json'])
        manifest['version']=version;manifest['api_contract']=contract
        asset=next(a for a in manifest['assets'] if a['path'].startswith('/assets/dashboard.') and a['path'].endswith('.js'))
        old=asset['path'];olddata=files.pop(old[1:])
        changed=olddata+b'\n/* disposable '+version.encode()+b' */\n'
        name='/assets/dashboard.'+sha(changed)+'.js'
        asset.update(path=name,**pin(changed));files[name[1:]]=changed
        old_sri=base64.b64encode(hashlib.sha256(olddata).digest())
        new_sri=base64.b64encode(hashlib.sha256(changed).digest())
        html=files['index.html'].replace(old.encode(),name.encode()).replace(old_sri,new_sri)
        files['index.html']=html;files['_headers']=files['_headers'].replace(old.encode(),name.encode())
        manifest['index']={'path':'/index.html',**pin(html)}
        files['manifest.json']=(json.dumps(manifest,sort_keys=True)+'\n').encode()
        output=io.BytesIO()
        with gzip.GzipFile(fileobj=output,mode='wb',mtime=0,filename='') as gz:
            with tarfile.open(fileobj=gz,mode='w',format=tarfile.USTAR_FORMAT) as tar:
                for name_in,data in sorted(files.items()):
                    member=tarfile.TarInfo(name_in);member.mode=0o644;member.size=len(data)
                    tar.addfile(member,io.BytesIO(data))
        package=output.getvalue()
        pkg=f'ai-commander-web-{version}.tar.gz'
        dist=signed/version;dist.mkdir()
        raw=(json.dumps({'component':'web','version':version,'tag':'web-'+version,'published':True,'publisher_public_key_id':sha(public),'source_commit':commit,'source_tree':tree,'build_ci_run':1,'api_contract':contract,'package':{'name':pkg,**pin(package)},'members':{n:pin(b) for n,b in files.items()}},sort_keys=True,indent=2)+'\n').encode()
        message=dist/'message';message.write_bytes(DOMAIN+raw)
        sig=run('openssl','pkeyutl','-sign','-inkey',key,'-rawin','-in',message).stdout
        message.unlink()
        entries={pkg:package,'web-release-manifest.json':raw,'web-release.sig':sig}
        for n,b in entries.items():(dist/n).write_bytes(b)
        (dist/'SHA256SUMS').write_text(''.join(f'{sha(b)}  {n}\n' for n,b in sorted(entries.items())))
        return dist,manifest,html,changed
    a=release('v0.5.0');b=release('v0.5.1');bad=release('v0.6.0',2)
    channel=root/'web-runtime';channel.mkdir(mode=0o755)
    return channel,public.hex(),a,b,bad
def exercise(req,fixture,process,check):
    channel,public,a,b,bad=fixture
    def command(action,dist=None,success=True):
        args=['python3',ROOT/'scripts/activate-web.py',action,'--root',channel,'--public-key',public]
        if dist:args+=['--dist',dist]
        result=run(*args,check=False)
        assert (result.returncode==0)==success, result.stderr.decode()[-500:]
        return json.loads(result.stdout) if success else None
    def wait_html(needle):
        end=time.monotonic()+12
        while time.monotonic()<end:
            st,body,h=req('/')
            if st==200 and needle in body.get('raw',''):
                assert h['Cache-Control']=='no-store' and "frame-ancestors 'none'" in h['Content-Security-Policy']
                return
            time.sleep(.1)
        raise AssertionError('Web activation HTML did not switch')
    def asset_path(m):
        return next(a['path'] for a in m['assets'] if a['path'].startswith('/assets/dashboard.') and a['path'].endswith('.js'))
    def verify_asset(fixture):
        path=asset_path(fixture[1])
        st,body,h=req(path)
        assert st==200 and body['raw'].encode()==fixture[3]
        assert h['Cache-Control']=='public, max-age=31536000, immutable'
        assert h['ETag']=='"'+sha(fixture[3])+'"'
        assert req(path,headers={'If-None-Match':h['ETag']})[0]==304
    wait_html('"/assets/dashboard.js"')
    check('unconfigured active pointer uses embedded dashboard',process.poll() is None)
    assert command('activate',a[0])['active']=='v0.5.0'
    wait_html(asset_path(a[1]));verify_asset(a)
    check('signed independent initial Web artifact served on same HTTPS origin',req('/assets/dashboard-config.js')[0]==200 and process.poll() is None)
    assert command('activate',b[0])=={'active':'v0.5.1','previous':'v0.5.0'}
    wait_html(asset_path(b[1]));verify_asset(b);verify_asset(a)
    check('hot Web switch retains previous immutable assets without Cloud restart',process.poll() is None)
    saved=(channel/'active.json').read_bytes()
    command('activate',bad[0],success=False)
    # A signed but API-incompatible release cannot replace the active index.
    assert (channel/'active.json').read_bytes()==saved
    changed=b[0]/'web-release.sig'
    original=changed.read_bytes();changed.write_bytes(bytes([original[0]^1])+original[1:])
    command('activate',b[0],success=False)
    changed.write_bytes(original)
    assert (channel/'active.json').read_bytes()==saved
    check('signature and API-contract rejection preserve active pointer',process.poll() is None)
    # A corrupt/missing local version pointer must retain the last verified
    # in-memory bytes rather than exposing unsigned files or interrupting API.
    tmp=channel/'invalid-pointer.tmp';tmp.write_text('{"active":"v9.9.9","previous":null}\n')
    os.replace(tmp,channel/'active.json');time.sleep(1.5)
    wait_html(asset_path(b[1]))
    tmp.write_bytes(saved);os.replace(tmp,channel/'active.json')
    assert command('rollback')=={'active':'v0.5.0','previous':'v0.5.1'}
    wait_html(asset_path(a[1]));verify_asset(a);verify_asset(b)
    check('atomic rollback serves both generations and original process remains live',process.poll() is None and req('/admin/session')[0]==200)
    assert req('/assets/unsigned-evil.js')[0]==404
