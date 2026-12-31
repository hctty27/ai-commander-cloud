"""Actual old Agents: pre-shared and manual-consent capability.
Synthetic ordinary account, localhost HTTPS/WSS, pinned public binaries.
No repeat local prompt from new Cloud; existing pairing upgrades in place.
"""
import hashlib
import json
import os
import pathlib
import re
import secrets
import select
import subprocess
import tempfile
import time
import uuid

# Public v0.3.10 artifact extracted only after stage_test_agent.py verifies
# the pinned archive size and SHA-256. This is the exact extracted executable.
LEGACY_V310_SHA256 = '9ba7b362e2675203667e5f4d4a6ba6abed1071949c74ff0a1b2074e44296e639'
MANUAL_V500_SHA256 = '84a0c98cec734997ad62140cf9a99422875945ce4f4150c82103bd18582615c3'
MANUAL_V501_SHA256 = '1c2222270373ee2b7ba6d113853e151c4dae539e1e3a2304e901744d7dde5e6a'


def execute(req, issuer, ca, A, Acsrf, B, Bcsrf, owner, member,
            member_other_family, share_email, check, manual_shared=False,current_release=False):
    assert os.geteuid() != 0 and issuer.startswith('https://localhost:')
    assert os.environ.get('AIC_TEST_SHARED_SPACE') == '1'
    assert os.environ.get('AIC_TEST_SHARED_OLD_AGENT') == '1' and share_email
    if current_release:
        assert manual_shared
        binary = pathlib.Path(os.environ['AIC_SHARED_CURRENT_AGENT_BIN']).resolve()
        old_sha, version = MANUAL_V501_SHA256, 'v0.5.1'
    elif manual_shared:
        binary = pathlib.Path(os.environ['AIC_SHARED_MANUAL_AGENT_BIN']).resolve()
        old_sha, version = MANUAL_V500_SHA256, 'v0.5.0'
    else:
        binary = pathlib.Path(os.environ.get('AIC_SHARED_OLD_AGENT_BIN',
            pathlib.Path(__file__).resolve().parents[1] / 'target/debug/agent')).resolve()
        old_sha, version = LEGACY_V310_SHA256, 'v0.3.10'
    assert hashlib.sha256(binary.read_bytes()).hexdigest() == old_sha
    assert subprocess.check_output([str(binary), 'version'], text=True, timeout=10).strip() == 'AI Commander '+version
    env = {k: v for k, v in os.environ.items() if not k.startswith('AIC_')} | {
        'AIC_TLS_CA': str(ca), 'LC_ALL': 'C', 'LANG': 'C'}
    ah = {'Cookie': A, 'Origin': issuer, 'X-AIC-CSRF': Acsrf}
    bh = {'Cookie': B, 'Origin': issuer, 'X-AIC-CSRF': Bcsrf}

    def tool(token, name, args=None):
        st, body, _ = req('/mcp', obj={'jsonrpc': '2.0', 'id': 997, 'method': 'tools/call',
            'params': {'name': name, 'arguments': args or {}}},
            headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/json, text/event-stream',
                     'MCP-Protocol-Version': '2025-11-25'})
        if st == 200 and isinstance(body.get('raw'), str):
            events = [json.loads(line[6:]) for line in body['raw'].splitlines() if line.startswith('data: ')]
            body = next(v for v in events if v.get('id') == 997)
        assert st == 200 and 'result' in body, f'legacy shared fixture MCP failed: {st}'
        result = body['result']
        data = result.get('structuredContent') or {}
        deadline = time.monotonic() + 20
        while data.get('status') in ('pending', 'executing', 'deferred'):
            assert time.monotonic() < deadline
            result = tool(token, 'get_tool_result', {'call_id': data['call_id']})
            data = result.get('structuredContent') or {}
        if data.get('status') in ('completed', 'failed', 'denied', 'revoked', 'interrupted') and data.get('result') is not None:
            return data['result']
        return result

    def message(r):
        return r['content'][0]['text']

    def list_devices(token, space=None):
        result = tool(token, 'list_devices', {'space_id': space} if space else {})
        assert not result.get('isError', False)
        return {row['id']: row for row in json.loads(message(result))}

    processes = []
    device = request_path = epoch = space_path = member_id = None
    with tempfile.TemporaryDirectory(prefix='aic-old-shared-native-') as td:
        root = pathlib.Path(td); root.chmod(0o700)
        prefix = root / 'installed'; exe = prefix / 'agent'
        proof = root / 'proof.txt'
        marker = 'legacy-shared-proof-' + secrets.token_hex(12)
        proof.write_text(marker)
        device_name = 'synthetic-manual-shared-agent' if manual_shared else 'synthetic-pre-shared-agent'
        try:
            installed = subprocess.run([str(binary), 'install', '--prefix', str(prefix),
                '--sha256', old_sha, '--relay', issuer, '--root', str(root),
                '--name', device_name, '--access-mode', 'os-user', '--confirm-os-user-access',
                '--allow-remote-https'], env=env, capture_output=True, timeout=30)
            assert installed.returncode == 0
            p = subprocess.Popen([str(exe), 'remote', '--pair-os-user', '--prefix', str(prefix)],
                                 env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
            processes.append(p); buf = b''; deadline = time.monotonic() + 25
            while time.monotonic() < deadline:
                readable, _, _ = select.select([p.stdout], [], [], max(0, deadline - time.monotonic()))
                assert readable and p.poll() is None
                buf += os.read(p.stdout.fileno(), 4096)
                codes = re.findall(rb'^Pairing code: ([A-F0-9]{12})\r?$', buf, re.MULTILINE)
                if codes:
                    break
            assert len(codes) == 1
            code = codes[0].decode()
            assert req('/device/verify', obj={'user_code': code}, headers=ah)[0] == 200
            assert req('/device/approve', obj={'user_code': code}, headers=bh)[0] == 404
            assert req('/device/approve', obj={'user_code': code}, headers=ah)[0] == 200
            p.communicate(timeout=20); assert p.returncode == 0
            pair_path = prefix / 'os-user-pair.json'
            original_pair = pair_path.read_bytes()
            device = json.loads(original_pair)['device_id']; uuid.UUID(device)
            p = subprocess.Popen([str(exe), 'remote', '--run-os-user', '--prefix', str(prefix)],
                                 env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            processes.append(p)
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                st, rows, _ = req('/devices', headers=ah)
                if st == 200 and any(row['id'] == device and row['status'] == 'online' for row in rows):
                    break
                time.sleep(.1)
            else:
                raise AssertionError('legacy Agent did not become online')
            def owner_read():
                r = tool(owner, 'read_file', {'deviceId': device, 'path': str(proof)})
                return not r.get('isError', False) and marker in message(r)
            check('legacy '+version+' actual TLS/WSS owner read remains usable',
                  owner_read() and device in list_devices(owner) and device not in list_devices(member))
            st, space, _ = req('/account/shared-spaces', obj={'name': 'Synthetic legacy no shared capability'}, headers=ah)
            assert st == 200
            sid = space['id']; space_path = '/account/shared-spaces/' + sid
            st, invitation, _ = req(space_path + '/invite', obj={'email': share_email}, headers=ah)
            assert st == 200 and not invitation['sent']
            assert req('/account/shared-spaces/accept', obj={'token': invitation['token']}, headers=bh)[0] == 200
            st, members, _ = req(space_path + '/members', headers=ah)
            assert st == 200 and len(members['members']) == 1
            member_id = members['members'][0]['account_id']
            request_path = '/shared-spaces/' + sid + '/device-requests'
            st, pending, _ = req(request_path, obj={'device_id': device}, headers=ah)
            # Availability describes the whole named tenant Cloud, not
            # whether this particular old Agent negotiated shared runtime.
            # Per-device authorization still requires its own native consent.
            assert (st == 200 and pending['device_id'] == device
                    and pending['state'] == 'pending_local_consent'
                    and pending['device_sharing_available'] is True)
            epoch = pending['share_epoch']
            # Observe over multiple real consent synchronization/heartbeat
            # windows; the old binary cannot negotiate a local share prompt.
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                assert p.poll() is None and owner_read()
                assert device not in list_devices(member) and device not in list_devices(member, sid)
                assert not (prefix / 'shared-space-pending.json').exists()
                assert not (prefix / 'shared-space-receipts.json').exists()
                time.sleep(.5)
            st, requests, _ = req(request_path, headers=ah)
            # Global sharing remains enabled, but this device has no
            # native receipt and its durable request must remain pending.
            assert st == 200 and requests['device_sharing_available'] is True
            assert requests['agent_sharing_modes'][device]=='upgrade_required'
            assert any(row['device_id'] == device and row['share_epoch'] == epoch
                       and row['state'] == 'pending_local_consent' for row in requests['requests'])
            st, rows, _ = req('/devices', headers=bh)
            scoped_status, scoped, _ = req('/shared-spaces/' + sid + '/devices', headers=bh)
            check('old Agent stays invisible in member browser and MCP lists after real polling',
                  st == 200 and all(row['id'] != device for row in rows) and
                  scoped_status == 200 and scoped['device_sharing_available'] is True and scoped['devices'] == [] and
                  device not in list_devices(member) and not list_devices(member, sid) and
                  device not in list_devices(member_other_family) and not list_devices(member_other_family, sid))
            denied = [
                tool(token, 'read_file', {'deviceId': selector, 'path': str(proof), **extra})
                for token in (member, member_other_family)
                for selector in (device, device_name)
                for extra in ({}, {'space_id': sid})
            ]
            check('old Agent UUID/alias and independent member OAuth families cannot read via latent share',
                  all(r.get('isError', False) and marker not in message(r) for r in denied))
            check('browser pending share never mutates original legacy pairing or owner session',
                  owner_read() and pair_path.read_bytes() == original_pair and p.poll() is None)
            if manual_shared:
                # In-place native stopped CAS upgrade, no re-pair, no new
                # Cloud approval or local share prompt; same dormant v1
                # pairing and already-authorized browser request are used.
                p.terminate()
                p.wait(timeout=15)
                candidate=pathlib.Path(os.environ['AIC_SHARED_AGENT_BIN']).resolve()
                candidate_sha=hashlib.sha256(candidate.read_bytes()).hexdigest()
                assert candidate_sha != old_sha
                upgraded=subprocess.run([str(candidate),'upgrade','--prefix',str(prefix),
                    '--sha256',candidate_sha,'--from-sha256',old_sha,'--preserve-os-user'],
                    env=env,capture_output=True,timeout=90)
                assert upgraded.returncode == 0, 'native old-pair upgrade failed'
                assert pair_path.read_bytes()==original_pair and hashlib.sha256(exe.read_bytes()).hexdigest()==candidate_sha
                p=subprocess.Popen([str(exe),'remote','--run-os-user','--prefix',str(prefix)],env=env,
                    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                processes.append(p)
                def wait(predicate):
                    deadline=time.monotonic()+45
                    while time.monotonic()<deadline:
                        if predicate():return
                        time.sleep(.15)
                    raise AssertionError('upgraded old paired device did not complete owner-managed sharing')
                from shared_owner_managed import await_owner_managed_receipt
                await_owner_managed_receipt(prefix,sid,epoch,wait)
                wait(lambda: device in list_devices(member,sid))
                check('actual '+version+' old pairing and request become shareable after stopped native upgrade; no local prompt or re-pair',
                    pair_path.read_bytes()==original_pair
                    and req(request_path,headers=ah)[1]['agent_sharing_modes'][device]=='owner_managed'
                    and marker in message(tool(member,'read_file',{'deviceId':device,'space_id':sid,'path':str(proof)})))
                assert req(request_path+'/cancel',obj={'device_id':device,'share_epoch':epoch},headers=ah)[0]==200
                check('upgraded old paired device exact share revocation denies member and preserves owner',
                    device not in list_devices(member,sid) and owner_read())
                print('PASS actual '+version+' old pairing -> owner-managed sharing/no prompt/revocation',flush=True)
            else:
                print('PASS actual legacy Agent no shared capability: owner continues, member denied', flush=True)
        finally:
            try:
                if request_path and epoch and device:
                    req(request_path + '/cancel', obj={'device_id': device, 'share_epoch': epoch}, headers=ah)
                if space_path and member_id:
                    req(space_path + '/remove', obj={'account_id': member_id}, headers=ah)
                if device:
                    req('/device/revoke', obj={'device_id': device}, headers=ah)
            finally:
                for process in processes:
                    if process.poll() is None:
                        process.terminate()
                        try:process.wait(timeout=10)
                        except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
