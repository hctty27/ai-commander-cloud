"""Explicit disposable GitHub CI fixture for a real Linux UID-0 shared Agent.
Cloud and the test controller remain ordinary UID; no live accounts/devices.
Only exact sudo children and files beneath the generated runner temp are used.
"""
import hashlib
import json
import os
import pathlib
import pty
import re
import select
import shutil
import stat
import subprocess
import tempfile
import time
import uuid

ROOT_HELPER = r'''
import hashlib,json,os,pathlib,shutil,signal,stat,sys,time
parent=pathlib.Path(sys.argv[1])
uid=int(sys.argv[2]); binary=pathlib.Path(sys.argv[3]); action=sys.argv[4]; args=sys.argv[5:]
assert os.geteuid()==0 and parent.is_absolute() and parent.name.startswith("aic-root-shared-fixture-")
assert parent.resolve()==parent and stat.S_ISDIR(parent.lstat().st_mode) and parent.lstat().st_uid==uid
run=pathlib.Path("/run"); assert run.resolve()==run and run.lstat().st_uid==0 and run.lstat().st_mode&0o022==0
root=run/parent.name; artifact=root/"artifact-agent"; exe=root/"installed"/"agent"
names=("install","pair","runtime","confirm-one","confirm-two","withdraw")
def root_metadata():
    st=root.lstat(); assert root.resolve()==root and stat.S_ISDIR(st.st_mode) and st.st_uid==0 and st.st_mode&0o077==0
def safe_root():
    root_metadata()
    marker=root/".fixture-owner"
    private(marker)
    assert marker.read_text()==str(parent)+":"+str(uid), "root fixture ownership marker mismatch"
def private(path):
    assert path.is_relative_to(root) and path.resolve()==path
    st=path.lstat(); assert stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_mode&0o077==0
def exact_pid(name):
    assert name in names
    path=root/(name+".pid")
    if not path.exists(): return None
    private(path); pid=int(path.read_text());assert pid>1
    proc=pathlib.Path("/proc")/str(pid)
    try:
        observed=os.readlink(proc/"exe")
        if observed!=str(artifact if name=="install" else exe) or proc.stat().st_uid!=0:return None
    except (FileNotFoundError,ProcessLookupError,PermissionError):return None
    return pid
def stop_exact(name):
    pid=exact_pid(name)
    if pid is None:return
    try:os.kill(pid,signal.SIGTERM)
    except ProcessLookupError:return
    for _ in range(100):
        if exact_pid(name)!=pid:return
        time.sleep(.05)
    # Only this still-exact disposable root process can be reaped.
    if exact_pid(name)==pid:
        try:os.kill(pid,signal.SIGKILL)
        except ProcessLookupError:return
    for _ in range(100):
        if exact_pid(name)!=pid:return
        time.sleep(.05)
    raise RuntimeError("disposable root process did not stop")
if action=="init":
    root.mkdir(mode=0o700);root_metadata()
    marker=root/".fixture-owner"
    fd=os.open(marker,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"w") as f:f.write(str(parent)+":"+str(uid))
    safe_root()
    digest=args[0];assert len(digest)==64 and all(c in "0123456789abcdef" for c in digest)
    assert binary.resolve()==binary and stat.S_ISREG(binary.lstat().st_mode)
    fd=os.open(artifact,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o700)
    with binary.open("rb") as source,os.fdopen(fd,"wb") as dest:
        shutil.copyfileobj(source,dest);dest.flush();os.fsync(dest.fileno())
    with artifact.open("rb") as f:assert hashlib.file_digest(f,"sha256").hexdigest()==digest
    path=root/"proof.txt"
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:f.write(b"synthetic UID0 root owner proof\n")
elif action=="cleanup":
    if root.exists():
        safe_root()
        for name in names:stop_exact(name)
        assert not any(exact_pid(name) for name in names)
        shutil.rmtree(root)
else:
    safe_root()
    if action=="receipt":
        path=root/"installed"/"os-user-pair.json";private(path)
        print(json.loads(path.read_text())["device_id"])
    elif action=="pending":
        import uuid
        sid,epoch,owner_id,device_id,label=args
        for value in (sid,epoch,owner_id,device_id):assert str(uuid.UUID(value))==value
        path=root/"installed"/"shared-space-pending.json"
        if path.exists():
            private(path);prompt=json.loads(path.read_text())
            request=(prompt or {}).get("request",{})
            stamp=request.get("stamp",{})
            grant=stamp.get("access_grant",{})
            exact=(request.get("request_id")==epoch and request.get("share_epoch")==epoch
                   and request.get("space_id")==sid and request.get("space_name")==label
                   and request.get("owner_account_id")==owner_id and stamp.get("device_id")==device_id
                   and grant.get("mode")=="full_linux_root_v1")
            print("yes" if exact else "no")
        else:print("no")
    elif action=="write-proof":
        path=root/"member-write.txt";private(path)
        print("yes" if path.read_bytes()==b"synthetic delegated root write" else "no")
    elif action=="withdrawn":
        import uuid
        epoch=str(uuid.UUID(args[0]));path=root/"installed"/"shared-space-withdrawals.json"
        if path.exists():
            private(path)
            rows=json.loads(path.read_text())["withdrawals"]
            print("yes" if any(row["receipt"]["consent"]["share_epoch"]==epoch and row["pending"] is False for row in rows) else "no")
        else:print("no")
    elif action=="stop":stop_exact(args[0])
    else:raise RuntimeError("unknown fixture helper operation")
'''

ROOT_LAUNCH = r'''
import hashlib,os,pathlib,stat,sys
parent=pathlib.Path(sys.argv[1]); uid=int(sys.argv[2]); binary=pathlib.Path(sys.argv[3]); digest=sys.argv[4]
name=sys.argv[5]; exe=pathlib.Path(sys.argv[6]); args=sys.argv[7:]
assert os.geteuid()==0 and parent.is_absolute() and parent.name.startswith("aic-root-shared-fixture-")
assert parent.resolve()==parent and stat.S_ISDIR(parent.lstat().st_mode) and parent.lstat().st_uid==uid
run=pathlib.Path("/run");assert run.resolve()==run and run.lstat().st_uid==0 and run.lstat().st_mode&0o022==0
root=run/parent.name;st=root.lstat()
assert root.resolve()==root and stat.S_ISDIR(st.st_mode) and st.st_uid==0 and st.st_mode&0o077==0
marker=root/".fixture-owner"; m=marker.lstat()
assert marker.resolve()==marker and stat.S_ISREG(m.st_mode) and m.st_uid==0 and m.st_mode&0o077==0
assert marker.read_text()==str(parent)+":"+str(uid)
assert name in ("install","pair","runtime","confirm-one","confirm-two","withdraw")
assert exe==(root/"artifact-agent" if name=="install" else root/"installed"/"agent")
assert exe.resolve()==exe and stat.S_ISREG(exe.lstat().st_mode)
assert exe.lstat().st_uid==0
with exe.open("rb") as f:assert hashlib.file_digest(f,"sha256").hexdigest()==digest
os.umask(0o077)
pid_path=root/(name+".pid")
fd=os.open(pid_path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
with os.fdopen(fd,"w") as f:f.write(str(os.getpid()))
os.chdir(root)
os.execv(str(exe),[str(exe),*args])
'''


# Never echo raw subprocess output. Even an isolated failed executable may
# include an argument, absolute path, pairing credential, or generated secret.
def install_failure(returncode, captured):
    raw = (captured or b'').decode('utf-8', 'replace') if isinstance(captured, bytes) else (captured or '')
    classes = (
        ('ancestor', 'unsafe root installation path ancestor'),
        ('root_identity', 'Linux-root installation requires the actual root account'),
        ('root_identity', 'Linux-root consent requires real and effective UID/GID 0'),
        ('root_launch', 'root receipt requires Linux-root launch'),
        ('root_path', 'root installation path must be canonical'),
        ('root_path', 'root installation path must be absolute'),
        ('root_path', 'prefix parent must exist'),
        ('root_path', 'authorized root must exist'),
        ('checksum', 'artifact checksum mismatch'),
        ('checksum', 'artifact changed before copy'),
        ('checksum', 'invalid stored checksum'),
        ('checksum', 'invalid SHA256'),
        ('private_metadata', 'installation paths must be private regular files/directories owned by this user'),
        ('private_metadata', 'dormant installation prefix must be owner-only mode 0700'),
        ('identity_changed', 'dormant installation prefix identity changed'),
        ('identity_changed', 'dormant installation file identity changed'),
        ('identity_changed', 'OS-user working directory changed'),
        ('prefix_exists', 'installation prefix must not already exist'),
        ('relay_origin', 'relay must use canonical URL'),
        ('relay_origin', 'invalid relay origin'),
        ('relay_origin', 'HTTPS relay'),
        ('bounded_config', 'launch configuration too large'),
        ('proc_exe', 'Linux /proc/self/exe is required'),
        ('permission_denied', 'PermissionError:'),
        ('permission_denied', 'Permission denied'),
        ('no_space', 'No space left on device'),
        ('not_found', 'FileNotFoundError:'),
        ('not_found', 'No such file or directory'),
        ('exec_format', 'Exec format error'),
        ('loader', 'error while loading shared libraries'),
        ('sudo_refused', 'sudo:'),
        ('panic', 'panicked at'),
    )
    kind = next((label for label, phrase in classes if phrase.lower() in raw.lower()), 'unknown')
    # For Python -c helper assertion only, report fixed interpreter line index.
    # This index is in ROOT_LAUNCH above; no path, source text or args.
    if kind == 'unknown' and 'AssertionError' in raw:
        lines = re.findall(r'File "<string>", line ([0-9]+)', raw)
        kind = 'launcher_assertion_line_' + lines[-1] if lines and int(lines[-1]) <= len(ROOT_LAUNCH.splitlines()) else 'launcher_assertion'
    return f'actual UID0 installation refused (code={returncode}, class={kind})'


def diagnostic_preflight():
    # Run the identical native root installation command and helper on a
    # disposable hosted CI runner, without requiring a real Cloud connection.
    assert os.environ.get('GITHUB_ACTIONS') == 'true'
    assert os.environ.get('AIC_TEST_ROOT_SHARED') == '1'
    assert os.environ.get('AIC_TEST_SHARED_SPACE') == '1'
    assert os.geteuid() != 0
    runner = pathlib.Path(os.environ['RUNNER_TEMP']).resolve()
    workspace = pathlib.Path(os.environ['GITHUB_WORKSPACE']).resolve()
    binary = pathlib.Path(os.environ['AIC_SHARED_AGENT_BIN']).resolve()
    assert binary.is_relative_to(workspace) or binary.is_relative_to(runner)
    assert binary.is_file()
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    def trusted(name):
        path = pathlib.Path(name).resolve()
        assert path.is_relative_to('/usr/bin') and stat.S_ISREG(path.stat().st_mode)
        for part in (path, *path.parents):
            metadata = part.lstat()
            assert metadata.st_uid == 0 and metadata.st_mode & 0o022 == 0 and not stat.S_ISLNK(metadata.st_mode)
        return str(path)
    sudo = trusted('/usr/bin/sudo')
    python = trusted('/usr/bin/python3')
    trusted('/usr/bin/env')
    trusted('/usr/bin/id')
    assert subprocess.check_output([sudo, '-n', '--', '/usr/bin/id', '-u'], text=True, timeout=10).strip() == '0'
    with tempfile.TemporaryDirectory(prefix='aic-root-shared-fixture-', dir=runner) as td:
        parent = pathlib.Path(td).resolve()
        root = pathlib.Path('/run') / parent.name
        artifact = root / 'artifact-agent'
        prefix = root / 'installed'
        base = [sudo, '-n', '--', '/usr/bin/env', '-i', 'PATH=/usr/bin:/bin']
        helper = [*base, python, '-I', '-c', ROOT_HELPER, str(parent), str(os.getuid()), str(binary)]
        try:
            init = subprocess.run([*helper, 'init', digest], capture_output=True, timeout=30)
            assert init.returncode == 0, install_failure(init.returncode, init.stdout + init.stderr)
            cmd = [*base, 'HOME=' + str(root), 'LC_ALL=C', 'LANG=C', 'AIC_TEST_SHARED_SPACE=1',
                   python, '-I', '-c', ROOT_LAUNCH, str(parent), str(os.getuid()), str(binary), digest,
                   'install', str(artifact), 'install', '--prefix', str(prefix), '--sha256', digest,
                   '--relay', 'https://localhost:1', '--root', str(root), '--name', 'synthetic-root-uid0',
                   '--access-mode', 'linux-root', '--confirm-linux-root-access', '--allow-remote-https']
            p = subprocess.run(cmd, capture_output=True, timeout=45)
            assert p.returncode == 0, install_failure(p.returncode, p.stdout + p.stderr)
            assert b'Verified dormant OS-user installation.' in p.stdout
            print('PASS actual release-profile UID0 dormant native installation (no network)', flush=True)
        finally:
            cleanup = subprocess.run([*helper, 'cleanup'], capture_output=True, timeout=30)
            assert cleanup.returncode == 0, 'exact root diagnostic cleanup failed'


def execute(req, issuer, ca, A, Acsrf, B, Bcsrf, owner, owner_sibling,
            member, member_other_family, client, share_email, owner_account_id, check):
    assert os.environ.get('AIC_TEST_ROOT_SHARED') == '1'
    assert os.environ.get('AIC_TEST_SHARED_SPACE') == '1'
    assert os.environ.get('GITHUB_ACTIONS') == 'true', 'root fixture requires disposable GitHub runner'
    assert os.geteuid() != 0 and issuer.startswith('https://localhost:')
    runner = pathlib.Path(os.environ['RUNNER_TEMP']).resolve()
    workspace = pathlib.Path(os.environ['GITHUB_WORKSPACE']).resolve()
    binary = pathlib.Path(os.environ['AIC_SHARED_AGENT_BIN']).resolve()
    assert binary.is_relative_to(workspace) or binary.is_relative_to(runner)
    assert binary.is_file() and share_email and str(uuid.UUID(owner_account_id))==owner_account_id
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    def trusted_system_binary(name):
        path=pathlib.Path(name).resolve()
        assert path.is_relative_to('/usr/bin') and stat.S_ISREG(path.stat().st_mode)
        for part in (path,*path.parents):
            metadata=part.lstat()
            assert metadata.st_uid==0 and metadata.st_mode&0o022==0 and not stat.S_ISLNK(metadata.st_mode)
        return str(path)
    sudo=trusted_system_binary('/usr/bin/sudo')
    python=trusted_system_binary('/usr/bin/python3')
    trusted_system_binary('/usr/bin/env')
    trusted_system_binary('/usr/bin/id')
    assert subprocess.check_output([sudo, '-n', '--', '/usr/bin/id', '-u'], text=True, timeout=10).strip() == '0'
    ah = {'Cookie': A, 'Origin': issuer, 'X-AIC-CSRF': Acsrf}
    bh = {'Cookie': B, 'Origin': issuer, 'X-AIC-CSRF': Bcsrf}
    env = {k: v for k, v in os.environ.items() if not k.startswith('AIC_')} | {
        'AIC_TLS_CA': str(ca), 'AIC_TEST_SHARED_SPACE': '1', 'LC_ALL': 'C', 'LANG': 'C'}

    def wait(test, seconds=45):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if test():
                return
            time.sleep(.1)
        raise AssertionError('isolated UID0 shared fixture condition not reached')

    def raw(token, name, args=None):
        st, body, headers = req('/mcp', obj={'jsonrpc': '2.0', 'id': 998, 'method': 'tools/call',
            'params': {'name': name, 'arguments': args or {}}},
            headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/json, text/event-stream',
                     'MCP-Protocol-Version': '2025-11-25'})
        if st == 200 and isinstance(body.get('raw'), str):
            events = [json.loads(line[6:]) for line in body['raw'].splitlines() if line.startswith('data: ')]
            body = next(v for v in events if v.get('id') == 998)
        return st, body

    def tool(token, name, args=None):
        st, body = raw(token, name, args)
        assert st == 200 and 'result' in body, f'UID0 synthetic MCP request failed: {st}'
        return body['result']

    def completed(token, result):
        deadline = time.monotonic() + 20
        while (result.get('structuredContent') or {}).get('status') in ('pending', 'executing', 'deferred'):
            assert time.monotonic() < deadline
            result = tool(token, 'get_tool_result', {'call_id': result['structuredContent']['call_id']})
            time.sleep(.05)
        data = result.get('structuredContent') or {}
        if data.get('status') in ('completed', 'failed', 'denied', 'revoked', 'interrupted') and data.get('result') is not None:
            return data['result']
        return result

    def message(result):
        return result['content'][0]['text']

    def listing(token):
        r = tool(token, 'list_devices', {})
        assert not r.get('isError', False)
        return {row['id']: row for row in json.loads(message(r))}

    def ready(device):
        st, rows, _ = req('/devices', headers=ah)
        return st == 200 and any(row['id'] == device and row['status'] == 'online' for row in rows)

    def pair_code(process):
        buf = b''; deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            readable, _, _ = select.select([process.stdout], [], [], max(0, deadline - time.monotonic()))
            assert readable and process.poll() is None
            buf += os.read(process.stdout.fileno(), 4096)
            codes = re.findall(rb'^Pairing code: ([A-F0-9]{12})\r?$', buf, re.MULTILINE)
            if codes:
                assert len(codes) == 1
                return codes[0].decode()
        raise AssertionError('isolated native pairing code unavailable')

    def approve(process, root_mode=False):
        code = pair_code(process)
        mode='full_linux_root_v1' if root_mode else 'full_current_account_v1'
        st, verification, _=req('/device/verify', obj={'user_code': code}, headers=ah)
        assert st == 200 and verification['requested_access']==mode
        payload={'user_code': code}
        if root_mode:
            payload['requested_access']=mode
        assert req('/device/approve', obj=payload, headers=bh)[0] == 404
        if root_mode:
            check('root pairing cannot be approved with omitted or ordinary account scope',
                  req('/device/approve', obj={'user_code':code}, headers=ah)[0]==400 and
                  req('/device/approve', obj={'user_code':code,'requested_access':'full_current_account_v1'}, headers=ah)[0]==400)
        st, approved, _=req('/device/approve', obj=payload, headers=ah)
        assert st==200 and approved=={'approved':True,'requested_access':mode}
        process.communicate(timeout=25); assert process.returncode == 0
        if root_mode:
            check('owner explicitly approves actual native root scope, never foreign or ordinary scope',True)

    with tempfile.TemporaryDirectory(prefix='aic-root-shared-fixture-', dir=runner) as td:
        parent = pathlib.Path(td).resolve()
        # The real root installer refuses ordinary-writable ancestors. /run
        # is a trusted volatile root-owned parent on the disposable runner.
        root = pathlib.Path('/run') / parent.name
        artifact = root / 'artifact-agent'
        prefix = root / 'installed'
        exe = prefix / 'agent'
        ordinary = parent / 'ordinary-sibling'
        ordinary.mkdir(mode=0o700)
        (ordinary / 'proof.txt').write_text('synthetic ordinary sibling proof')
        ordinary_prefix = ordinary / 'installed'
        ordinary_exe = ordinary_prefix / 'agent'
        root_processes = []
        ordinary_processes = []
        devices = []
        shares = []

        def helper(action, *args):
            p = subprocess.run([sudo, '-n', '--', '/usr/bin/env', '-i', 'PATH=/usr/bin:/bin', python, '-I', '-c', ROOT_HELPER, str(parent), str(os.getuid()),
                                str(binary), action, *map(str, args)], capture_output=True, text=True, timeout=30)
            assert p.returncode == 0, 'exact root fixture helper failed: ' + action
            return p.stdout.strip()

        def launch_root(name, program, args, locale='C', **kwargs):
            p = subprocess.Popen([sudo, '-n', '--', '/usr/bin/env', '-i', 'PATH=/usr/bin:/bin',
                                  'HOME=' + str(root), 'LC_ALL=' + locale, 'LANG=' + locale, 'AIC_TLS_CA=' + str(ca),
                                  'AIC_TEST_SHARED_SPACE=1', python, '-I', '-c', ROOT_LAUNCH, str(parent),
                                  str(os.getuid()), str(binary), digest, name, str(program), *map(str, args)], **kwargs)
            root_processes.append((name, p))
            return p

        def local_prompt(name, action, space=None, expected=None, zh=False):
            master, slave = pty.openpty()
            p = launch_root(name, exe, action, locale='zh_CN.UTF-8' if zh else 'C', stdin=slave, stdout=slave, stderr=slave, close_fds=True)
            os.close(slave)

            def read_until(needles):
                buf = b''; end = time.monotonic() + 12
                while not any(needle in buf for needle in needles):
                    ready_fds, _, _ = select.select([master], [], [], max(0, end - time.monotonic()))
                    assert ready_fds and p.poll() is None
                    buf += os.read(master, 4096)
                    assert len(buf) < 24000
                return buf
            try:
                if space:
                    menu = read_until([b'Select a share to revoke'])
                    rows = re.findall(rb'^([0-9]+)\. [^\r\n]+ \(' + space.encode() + rb'\)\r?$', menu, re.MULTILINE)
                    assert len(rows) == 1
                    os.write(master, rows[0] + b'\n')
                    read_until([b'Type yes to revoke'])
                else:
                    assert expected is not None
                    shown=read_until([b'Type yes to approve', '输入 yes 授权'.encode()])
                    label,sid=expected
                    assert label.encode() in shown and sid.encode() in shown and b'root (UID 0)' in shown
                    warning=('整台机器的 root 文件和命令权限'.encode() if zh else b'machine-wide root file and command access')
                    assert warning in shown, 'root local prompt did not display full machine-wide scope'
                os.write(master, b'yes\n')
                assert p.wait(timeout=12) == 0
            finally:
                if p.poll() is None:
                    helper('stop', name)
                    p.wait(timeout=10)
                os.close(master)

        def share(label, prompt_name, device):
            st, space, _ = req('/account/shared-spaces', obj={'name': label}, headers=ah)
            assert st == 200
            sid = space['id']; path = '/account/shared-spaces/' + sid
            st, invite, _ = req(path + '/invite', obj={'email': share_email}, headers=ah)
            assert st == 200 and not invite['sent']
            assert req('/account/shared-spaces/accept', obj={'token': invite['token']}, headers=bh)[0] == 200
            st, members, _ = req(path + '/members', headers=ah)
            assert st == 200 and len(members['members']) == 1
            member_id = members['members'][0]['account_id']
            request_path = '/shared-spaces/' + sid + '/device-requests'
            st, pending, _ = req(request_path, obj={'device_id': device}, headers=ah)
            assert st == 200
            record = (sid, path, request_path, pending['share_epoch'], member_id, device)
            shares.append(record)
            assert sid not in {s['id'] for s in listing(member).get(device, {}).get('shared_spaces', [])}
            # Protected native pending is exact before showing the local
            # prompt; internal epochs need not be displayed to the user.
            wait(lambda: helper('pending', sid, pending['share_epoch'], owner_account_id, device, label) == 'yes')
            local_prompt(prompt_name, ['share'], expected=(label,sid), zh=prompt_name=='confirm-two')
            wait(lambda: sid in {s['id'] for s in listing(member).get(device, {}).get('shared_spaces', [])})
            return record

        def scoped(token, space, device, name, args=None):
            return tool(token, name, {'deviceId': device, 'space_id': space, **(args or {})})

        try:
            helper('init', digest)
            p = launch_root('install', artifact,
                ['install', '--prefix', prefix, '--sha256', digest, '--relay', issuer, '--root', root,
                 '--name', 'synthetic-root-uid0', '--access-mode', 'linux-root',
                 '--confirm-linux-root-access', '--allow-remote-https'],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            output, _ = p.communicate(timeout=45)
            assert p.returncode == 0, install_failure(p.returncode, output)
            pair = launch_root('pair', exe, ['remote', '--pair-os-user', '--prefix', prefix],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
            approve(pair, root_mode=True)
            device = helper('receipt')
            uuid.UUID(device); devices.append(device)
            runtime = launch_root('runtime', exe, ['remote', '--run-os-user', '--prefix', prefix],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            wait(lambda: ready(device))
            check('actual installed root UID0 Agent is online with protected local pairing',
                  runtime.poll() is None and device in listing(owner) and device not in listing(member))
            ordinary_install = subprocess.run([str(binary), 'install', '--prefix', str(ordinary_prefix), '--sha256', digest,
                '--relay', issuer, '--root', str(ordinary), '--name', 'synthetic-ordinary-sibling', '--access-mode',
                'os-user', '--confirm-os-user-access', '--allow-remote-https'], env=env, capture_output=True, timeout=30)
            assert ordinary_install.returncode == 0
            op = subprocess.Popen([str(ordinary_exe), 'remote', '--pair-os-user', '--prefix', str(ordinary_prefix)],
                                  env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
            ordinary_processes.append(op); approve(op)
            sibling = json.loads((ordinary_prefix / 'os-user-pair.json').read_text())['device_id'];uuid.UUID(sibling);devices.append(sibling)
            op = subprocess.Popen([str(ordinary_exe), 'remote', '--run-os-user', '--prefix', str(ordinary_prefix)],
                                  env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            ordinary_processes.append(op); wait(lambda: ready(sibling))
            one = share('Synthetic root share first', 'confirm-one', device)
            proof = str(root / 'proof.txt')
            result = completed(member, scoped(member, one[0], device, 'read_file', {'path': proof}))
            check('actual member reads root-owned 0600 synthetic proof through delegated native WSS',
                  not result.get('isError', False) and 'synthetic UID0 root owner proof' in message(result))
            result = completed(member, scoped(member, one[0], device, 'write_file',
                {'path': str(root / 'member-write.txt'), 'content': 'synthetic delegated root write'}))
            check('actual member writes only synthetic root-owned fixture file',
                  not result.get('isError', False) and helper('write-proof') == 'yes')
            result = completed(member, scoped(member, one[0], device, 'start_process',
                {'command': 'id -u', 'timeout_ms': 1000}))
            check('real delegated native command executes as exact UID0 account',
                  not result.get('isError', False) and re.search(r'(?m)^\s*0\s*$', message(result)) is not None)
            check('root device sharing never includes unrelated ordinary device',
                  sibling not in listing(member) and sibling in listing(owner_sibling) and
                  tool(member, 'read_file', {'deviceId': sibling, 'path': str(ordinary / 'proof.txt')}).get('isError', False))
            two = share('Synthetic root independent sibling share', 'confirm-two', device)
            async_call = scoped(member, one[0], device, 'start_process',
                {'command': 'printf synthetic-root-family; sleep 2', 'timeout_ms': 1500})
            cid = (async_call.get('structuredContent') or {}).get('call_id')
            assert cid
            check('root delegated deferred result is isolated from owner and another member OAuth family',
                  tool(owner, 'get_tool_result', {'call_id': cid}).get('isError', False) and
                  tool(member_other_family, 'get_tool_result', {'call_id': cid}).get('isError', False))
            check('exact root member OAuth family receives its own synthetic result',
                  'synthetic-root-family' in message(completed(member, async_call)))
            assert req(one[1] + '/remove', obj={'account_id': one[4]}, headers=ah)[0] == 200
            check('root membership removal revokes exact first share but independent root share remains',
                  scoped(member, one[0], device, 'read_file', {'path': proof}).get('isError', False) and
                  'synthetic UID0 root owner proof' in message(completed(member,
                    scoped(member, two[0], device, 'read_file', {'path': proof}))))
            assert req('/revoke', form={'token': member, 'client_id': client})[0] == 200
            check('old member OAuth family cannot invoke root device while sibling member family remains',
                  raw(member, 'read_file', {'deviceId': device, 'space_id': two[0], 'path': proof})[0] == 401 and
                  'synthetic UID0 root owner proof' in message(completed(member_other_family,
                    scoped(member_other_family, two[0], device, 'read_file', {'path': proof}))))
            local_prompt('withdraw', ['share', 'revoke'], space=two[0])
            wait(lambda: device not in listing(member_other_family))
            wait(lambda: helper('withdrawn', two[3]) == 'yes')
            check('root local exact withdrawal syncs durable ACK and denies remaining member family',
                  scoped(member_other_family, two[0], device, 'read_file', {'path': proof}).get('isError', False))
            check('root local withdrawal preserves original owner and independent ordinary sibling',
                  'synthetic UID0 root owner proof' in message(completed(owner,
                    tool(owner, 'read_file', {'deviceId': device, 'path': proof}))) and
                  'synthetic ordinary sibling proof' in message(completed(owner_sibling,
                    tool(owner_sibling, 'read_file', {'deviceId': sibling, 'path': str(ordinary / 'proof.txt')}))))
            print('PASS actual isolated UID0 shared native HTTPS/WSS matrix', flush=True)
        finally:
            try:
                for sid, path, request_path, epoch, member_id, device in shares:
                    req(request_path + '/cancel', obj={'device_id': device, 'share_epoch': epoch}, headers=ah)
                    req(path + '/remove', obj={'account_id': member_id}, headers=ah)
                for device in devices:
                    req('/device/revoke', obj={'device_id': device}, headers=ah)
            finally:
                try:
                    for process in ordinary_processes:
                        if process.poll() is None:
                            process.terminate()
                            try:process.wait(timeout=10)
                            except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
                finally:
                    # Root-owned exact process identities and directory are
                    # removed even if a browser/API cleanup failed.
                    helper('cleanup')
                    for name, process in root_processes:
                        if process.poll() is None:
                            process.wait(timeout=10)
