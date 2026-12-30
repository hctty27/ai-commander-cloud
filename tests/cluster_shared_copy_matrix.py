"""Real shared cross-node copy using two fixture Cloud instances and native Agents.
Only synthetic test accounts, localhost HTTPS/TLS NATS and temporary files.
"""
import hashlib
import json
import os
import pathlib
import pty
import re
import select
import subprocess
import time
import uuid


def execute(req, peer_req, issuer, ca, ah, bh, owner_token, member_token,
            share_email, rpc, check, control_a, control_b, gateway, root,
            a_device, a_root, b_device, b_root, stop, route_snapshot=None,
            member_sibling=None, http_connections=None, new_http_family=None, renew_tokens=None, old_cloud_peer=None, cloud_memory=None,inspect_access=None):
    assert os.geteuid() != 0 and issuer.startswith('https://localhost:')
    assert os.environ.get('AIC_TEST_SHARED_SPACE') == '1' and share_email
    binary = pathlib.Path(os.environ['AIC_SHARED_AGENT_BIN']).resolve()
    binary_hash = hashlib.sha256(binary.read_bytes()).hexdigest()
    env = {k: v for k, v in os.environ.items() if not k.startswith('AIC_')} | {
        'AIC_TLS_CA': str(ca), 'AIC_TEST_SHARED_SPACE': '1', 'LC_ALL': 'C', 'LANG': 'C'}
    if os.environ.get('AIC_TEST_SHARED_CLUSTER_TRACE')=='1':env['AIC_TEST_SHARED_CLUSTER_TRACE']='1'
    owner_root = root / 'cluster-member-owned'
    owner_root.mkdir(mode=0o700)
    prefix = owner_root / 'installed'
    child_pair = child_runtime = None
    member_device = None
    shares = []

    def wait(test, seconds=40):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if test():
                return
            time.sleep(.1)
        raise AssertionError('shared cluster fixture condition not reached')

    def listing(request, token):
        result = rpc(request, token, 'list_devices', {})
        assert not result.get('isError', False)
        return {row['id']: row for row in json.loads(result['content'][0]['text'])}

    def ready():
        st, rows, _ = peer_req('/devices', headers=bh)
        return st == 200 and any(r['id'] == member_device and r['status'] == 'online' for r in rows)

    def confirm_local(native_root,sid,epoch):
        p = native_root / 'installed'

        def pending():
            try:
                raw=json.loads((p / 'shared-space-pending.json').read_text())
                if not isinstance(raw,dict):return False
                request=raw.get("request",{})
                return request.get("space_id")==sid and request.get("share_epoch")==epoch and request.get("request_id")==epoch
            except (FileNotFoundError, ValueError):
                return False

        wait(pending)
        master, slave = pty.openpty()
        process = subprocess.Popen([str(p / 'agent'), 'share'], stdin=slave, stdout=slave,
                                   stderr=slave, env=env, close_fds=True)
        os.close(slave)
        try:
            buf = b''
            deadline = time.monotonic() + 10
            while b'yes' not in buf or sid.encode() not in buf:
                readable, _, _ = select.select([master], [], [], max(0, deadline - time.monotonic()))
                assert readable and process.poll() is None
                buf += os.read(master, 4096)
                assert len(buf) < 16000
            os.write(master, b'yes\n')
            assert process.wait(timeout=10) == 0
        finally:
            if process.poll() is None:
                stop(process)
            os.close(master)

    def create_space(label):
        st, space, _ = req('/account/shared-spaces', obj={'name': label}, headers=ah)
        assert st == 200
        sid = space['id']; path = '/account/shared-spaces/' + sid
        st, invite, _ = peer_req(path + '/invite', obj={'email': share_email}, headers=ah)
        assert st == 200 and not invite['sent']
        assert req('/account/shared-spaces/accept', obj={'token': invite['token']}, headers=bh)[0] == 200
        st, membership, _ = peer_req(path + '/members', headers=ah)
        assert st == 200 and len(membership['members']) == 1
        record = [sid, path, membership['members'][0]['account_id'], []]
        shares.append(record)
        return record

    def add_device(space, device, native_root, request):
        sid, _, _, rows = space
        path = '/shared-spaces/' + sid + '/device-requests'
        st, pending, _ = request(path, obj={'device_id': device}, headers=ah)
        assert st == 200
        rows.append((path, device, pending['share_epoch']))
        confirm_local(native_root,sid,pending["share_epoch"])
        wait(lambda: sid in {s['id'] for s in listing(peer_req, member_token).get(device, {}).get('shared_spaces', [])})

    def remove_member(space, request):
        assert request(space[1] + '/remove', obj={'account_id': space[2]}, headers=ah)[0] == 200

    def tool(request, name, args):
        return rpc(request, member_token, name, args)

    def usage():
        result = tool(peer_req, 'get_monthly_usage', {})
        assert not result.get('isError', False)
        return json.loads(result['content'][0]['text'])

    def copy_args(src_device, src, dst_device, dst, src_space=None, dst_space=None):
        args = {'sourceDeviceId': src_device, 'sourcePath': str(src),
                'destinationDeviceId': dst_device, 'destinationPath': str(dst)}
        if src_space:
            args['sourceSpaceId'] = src_space
        if dst_space:
            args['destinationSpaceId'] = dst_space
        return args

    def start_copy(request, args):
        result = tool(request, 'copy_device_file', args)
        assert not result.get('isError', False), 'shared cluster copy refused'
        return json.loads(result['content'][0]['text'])['transfer_id']

    def status(request, transfer_id):
        r = tool(request, 'file_transfer_status', {'transferId': transfer_id})
        if r.get("isError",False):
            message=(r.get("content") or [{}])[0].get("text","")
            # Synthetic only; errors are bounded and no raw identifiers or
            # capability material is included in the diagnostic.
            kinds=("transfer unavailable","cluster file transfer outcome uncertain","authorization","shared","device")
            classification=next((v for v in kinds if v in message.lower()),"other")
            state={}
            for label,did in (("a",a_device),("b",b_device),("member",member_device)):
                state[label]=did in listing(req,member_token)
            print("Synthetic copy status refusal",classification,state,"node connections",control_a("status"),control_b("status"),flush=True)
        assert not r.get('isError', False), 'exact shared cluster transfer status refused'
        return json.loads(r['content'][0]['text'])

    def hash_file(path):
        digest = hashlib.sha256()
        with path.open('rb') as f:
            while chunk := f.read(1024 * 1024):
                digest.update(chunk)
        return digest.hexdigest()

    def copy(request, args, source, destination):
        ident = start_copy(request, args)
        # Owner is a different actor, not a substitute credential.
        assert rpc(req, owner_token, 'file_transfer_status', {'transferId': ident}).get('isError', False)
        assert rpc(peer_req, owner_token, 'cancel_file_transfer', {'transferId': ident}).get('isError', False)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            try:state = status(peer_req if request is req else req, ident)
            except AssertionError:
                print("Synthetic destination committed",destination.exists(),
                      bool(destination.exists() and hash_file(source)==hash_file(destination)),flush=True)
                raise
            if state['phase'] == 'completed':
                assert state['transport'] == 'relay' and state['sha256'] == hash_file(source) == hash_file(destination)
                assert source.stat().st_size == destination.stat().st_size
                return
            assert state['phase'] not in ('failed', 'cancelled', 'commit_uncertain', 'interrupted'), (state['phase'],state.get('failure'))
            time.sleep(.1)
        raise AssertionError('shared cluster copy did not finish')

    def observe(ident, predicate):
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            state = status(peer_req, ident)
            if predicate(state):
                return
            assert state['phase'] not in ('completed', 'failed', 'cancelled', 'commit_uncertain', 'interrupted'), state['phase']
            time.sleep(.05)
        raise AssertionError('shared cluster copy did not reach exact active stage')

    def denied(ident):
        return all(tool(request, action, {'transferId': ident}).get('isError', False)
                   for request in (req, peer_req) for action in ('file_transfer_status', 'cancel_file_transfer'))

    try:
        installed = subprocess.run([str(binary), 'install', '--prefix', str(prefix), '--sha256', binary_hash,
                                    '--relay', issuer, '--root', str(owner_root), '--name', 'cluster-member-own',
                                    '--access-mode', 'os-user', '--confirm-os-user-access', '--allow-remote-https'],
                                   env=env, capture_output=True, timeout=30)
        assert installed.returncode == 0
        exe = prefix / 'agent'
        child_pair = subprocess.Popen([str(exe), 'remote', '--pair-os-user', '--prefix', str(prefix)],
                                      env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
        buf = b''; deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            ready_fds, _, _ = select.select([child_pair.stdout], [], [], max(0, deadline - time.monotonic()))
            assert ready_fds and child_pair.poll() is None
            buf += os.read(child_pair.stdout.fileno(), 4096)
            codes = re.findall(rb'^Pairing code: ([A-F0-9]{12})\r?$', buf, re.MULTILINE)
            if codes:
                break
        assert len(codes) == 1
        code = codes[0].decode()
        assert peer_req('/device/verify', obj={'user_code': code}, headers=bh)[0] == 200
        assert req('/device/approve', obj={'user_code': code}, headers=ah)[0] == 404
        assert req('/device/approve', obj={'user_code': code}, headers=bh)[0] == 200
        child_pair.communicate(timeout=20); assert child_pair.returncode == 0
        member_device = json.loads((prefix / 'os-user-pair.json').read_text())['device_id']
        uuid.UUID(member_device)
        before_a = control_a('status')['connections']; before_b = control_b('status')['connections']
        gateway.admin_state('a', 'drain')
        try:
            child_runtime = subprocess.Popen([str(exe), 'remote', '--run-os-user', '--prefix', str(prefix)],
                                             env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            wait(ready)
            check('member-owned native device is on exact separate node',
                  control_a('status')['connections'] == before_a and control_b('status')['connections'] == before_b + 1)
        finally:
            gateway.admin_state('a', 'ready')

        main = create_space('Synthetic distributed shared copy')
        add_device(main, a_device, a_root, peer_req)
        add_device(main, b_device, b_root, req)
        sibling_space = create_space('Synthetic distributed independent share')
        add_device(sibling_space, a_device, a_root, peer_req)
        rows = listing(req, member_token)
        check('both remote shared devices and own device visible across cluster without duplicate',
              a_device in rows and b_device in rows and member_device in rows and
              rows[a_device]['ownership'] == 'shared' and rows[b_device]['ownership'] == 'shared' and
              rows[member_device]['ownership'] == 'owned' and 'group_id' not in rows[a_device])

        source_a = a_root / 'cluster-shared-source.bin'
        source_a.write_bytes(os.urandom(2 * 1024 * 1024 + 37))
        source_b = owner_root / 'cluster-own-source.bin'
        source_b.write_bytes(os.urandom(1024 * 1024 + 19))
        ambiguous = owner_root / 'ambiguous-cluster.bin'
        check('ambiguous remote shared endpoint fails closed',
              tool(req, 'copy_device_file', copy_args(a_device, source_a, member_device, ambiguous)).get('isError', False)
              and not ambiguous.exists())
        if os.environ.get('AIC_TEST_SHARED_HTTP') == '1':
            if renew_tokens: owner_token,_,member_token,member_sibling=renew_tokens(240)
            from cluster_shared_http_matrix import execute as shared_http
            def renew_http_access():
                nonlocal owner_token,member_token,member_sibling
                if renew_tokens:owner_token,_,member_token,member_sibling=renew_tokens(240)
                return owner_token,member_token,member_sibling
            def mixed_copy(ingress=peer_req,label="metadata"):
                before_mixed = usage()['used']
                destination = b_root / ('cluster-mixed-legacy-shared-copy-'+label+'.bin')
                copy(ingress,copy_args(a_device,source_a,b_device,destination,main[0],main[0]),source_a,destination)
                wait(lambda:usage()['used']==before_mixed+1 and usage()['reserved']==0)
                check('mixed legacy registry preserves actual two-delegated cross-node D2D copy and quota',
                      hash_file(destination)==hash_file(source_a))
            shared_http(req,peer_req,issuer,ca,ah,bh,owner_token,member_token,member_sibling,rpc,check,
                a_device=a_device,a_root=a_root,b_device=b_device,b_root=b_root,main=main,
                sibling_space=sibling_space,create_space=create_space,add_device=add_device,
                remove_member=remove_member,listing=listing,usage=usage,wait=wait,
                http_connections=http_connections,new_http_family=new_http_family,mixed_copy=mixed_copy,old_cloud_peer=old_cloud_peer,renew_access=renew_http_access,cloud_memory=cloud_memory,inspect_access=inspect_access)
            if os.environ.get('AIC_TEST_HTTP_BENCHMARK_ONLY')=='1':return
        else:
            # Existing v0.5.0 compatibility fixture explicitly refuses raw
            # clustered HTTP unless the new synthetic fixture mode is on.
            before_http = usage()['used']
            denied_http = a_root / 'cluster-shared-http-denied.bin'
            for entry in (req, peer_req):
                for method in ('prepare_file_upload','download_device_file','upload_attachment'):
                    args={'deviceId':a_device,'path':str(source_a if method=='download_device_file' else denied_http),'spaceId':main[0]}
                    if method=='upload_attachment':
                        args['file']={'download_url':'https://127.0.0.1/fixture','file_id':'fixture'}
                    http_denied=tool(entry,method,args)
                    assert http_denied.get('isError',False) and 'not supported in clustered mode' in http_denied['content'][0]['text']
            check('cluster shared HTTP explicitly unsupported at both authenticated entries without quota or target mutation',
                  not denied_http.exists() and usage()['used']==before_http and usage()['reserved']==0)

        if os.environ.get('AIC_TEST_SHARED_ATTACHMENT') == '1':
            if renew_tokens: owner_token,_,member_token,member_sibling=renew_tokens(240)
            from shared_attachment_matrix import execute as attachment_execute
            def create_revocable_attachment(kind):
                assert kind in ('member','device')
                space=create_space('Synthetic clustered attachment revoke '+kind)
                add_device(space,a_device,a_root,peer_req)
                path,device,epoch=space[3][0]
                cancelled=False
                def cancel_share():
                    nonlocal cancelled
                    if not cancelled:
                        assert req(path+'/cancel',obj={'device_id':device,'share_epoch':epoch},headers=ah)[0]==200
                        cancelled=True
                def revoke():
                    if kind=='member':remove_member(space,req)
                    else:cancel_share()
                def cleanup():
                    cancel_share()
                    wait(lambda:space[0] not in {s['id'] for s in listing(peer_req,member_token).get(a_device,{}).get('shared_spaces',[])})
                return space[0],revoke,cleanup
            # Use a dedicated real same-account/client OAuth family for the
            # active provider-body revoke. Keep member_sibling untouched for
            # the subsequent distributed handle/rolling handoff proofs.
            assert new_http_family is not None
            provider_family,_,revoke_provider_family,inspect_provider_family=new_http_family()
            primary_identity=inspect_provider_family(member_token)
            extra_identity=inspect_provider_family(provider_family)
            assert provider_family not in (member_token,member_sibling) and primary_identity['active'] and extra_identity['active']
            assert all(primary_identity[k]==extra_identity[k] for k in ('account_id','client_id','sub','aud'))
            def revoke_exact_provider_family():
                revoke_provider_family()
                assert not inspect_provider_family(provider_family)['active']
                assert inspect_provider_family(member_token)['active'] and inspect_provider_family(member_sibling)['active']
            try:
                attachment_execute(start=lambda token,name,args:rpc(peer_req,token,name,args),
                    status=lambda token,name,args:rpc(req,token,name,args),
                    member=member_token,owner=owner_token,other_family=provider_family,
                    device=a_device,root=a_root,primary=main[0],sibling=sibling_space[0],
                    create_revocable=create_revocable_attachment,check=check,
                    revoke_other_family=revoke_exact_provider_family)
                check('cross-node provider family revoked while original member and sibling families remain active',
                    not inspect_provider_family(provider_family)['active'] and inspect_provider_family(member_token)['active']
                    and inspect_provider_family(member_sibling)['active'])
            finally:
                revoke_provider_family()
        if renew_tokens: owner_token,_,member_token,member_sibling=renew_tokens(240)
        provider_denied = a_root / 'cluster-shared-provider-private-denied.bin'
        check('shared provider private URL denied without target mutation',
              tool(peer_req,'upload_attachment',{'deviceId':a_device,'path':str(provider_denied),
                  'spaceId':main[0],'file':{'download_url':'https://127.0.0.1/fixture','file_id':'fixture'}}).get('isError',False)
              and not provider_denied.exists())
        before = usage()['used']
        out = owner_root / 'cluster-shared-to-own.bin'
        copy(peer_req, copy_args(a_device, source_a, member_device, out, src_space=main[0]), source_a, out)
        check('actual cross-node shared-to-owned binary copy exact SHA', out.exists())
        into = a_root / 'cluster-own-to-shared.bin'
        copy(req, copy_args(member_device, source_b, a_device, into, dst_space=main[0]), source_b, into)
        check('actual cross-node owned-to-shared binary copy exact SHA', into.exists())
        wait(lambda:usage()['used']==before+2 and usage()['reserved']==0)
        # Revalidate both native receipts immediately before the two-share
        # path; read only a deterministic disposable file on the destination.
        b_marker=b_root/'cluster-shared-destination-proof.txt';b_marker.write_text('synthetic-destination-proof')
        for ingress in (req,peer_req):
            result=tool(ingress,'read_file',{'deviceId':b_device,'space_id':main[0],'path':str(b_marker)})
            deadline=time.monotonic()+15
            while (result.get("structuredContent") or {}).get("status") in ("pending","executing") and time.monotonic()<deadline:
                result=tool(ingress,"get_tool_result",{"call_id":result["structuredContent"]["call_id"]})
            check("destination B exact shared native receipt live before two-share copy",
                  not result.get("isError",False) and 'synthetic-destination-proof' in json.dumps(result))
        wait(lambda:usage()['used']==before+4 and usage()['reserved']==0)
        check('two exact native receipt read probes charged independently',usage()['used']==before+4)
        double = b_root / 'cluster-shared-to-shared.bin'
        copy(peer_req, copy_args(a_device, source_a, b_device, double, main[0], main[0]), source_a, double)
        check('actual cross-node two delegated endpoints copy exact SHA', double.exists())
        # Independent new logical calls (never replay the failed or uncertain
        # transfer ID). Detect intermittent dual-shared route/receipt failures.
        for iteration in range(5):
            before_rows=listing(req,member_token)
            assert all(main[0] in {s['id'] for s in before_rows.get(d,{}).get('shared_spaces',[])} for d in (a_device,b_device))
            if route_snapshot: print('Synthetic dual-shared repeat route snapshot before',iteration,route_snapshot(main[0],a_device,b_device,main[2]),flush=True)
            destination=b_root/f'cluster-both-shared-repeat-{iteration}.bin'
            copy(peer_req if iteration%2==0 else req,copy_args(a_device,source_a,b_device,destination,main[0],main[0]),source_a,destination)
            after_rows=listing(peer_req,member_token)
            assert all(main[0] in {s['id'] for s in after_rows.get(d,{}).get('shared_spaces',[])} for d in (a_device,b_device))
            if route_snapshot: print('Synthetic dual-shared repeat route snapshot after',iteration,route_snapshot(main[0],a_device,b_device,main[2]),flush=True)
            check(f'independent dual-shared cross-node copy repetition {iteration+1} exact SHA',hash_file(destination)==hash_file(source_a))
        same=b_root/'cluster-same-node-mixed.bin'
        copy(req,copy_args(member_device,source_b,b_device,same,dst_space=main[0]),source_b,same)
        check('actual same-node clustered owned-to-shared relay copy exact SHA',same.exists())
        wait(lambda: usage()['used'] == before + 11 and usage()['reserved'] == 0)
        check('nine independent copies and two native receipt reads charged once each; no child usage', usage()['used'] == before + 11)

        # Exact source-side revoke while native writes on another node.
        big = a_root / 'cluster-shared-revoke-source.bin'
        with big.open('wb') as f:
            f.truncate(128 * 1024 * 1024 + 11)
        target = owner_root / 'cluster-shared-revoke-target.bin'
        ident = start_copy(peer_req, copy_args(a_device, big, member_device, target, src_space=sibling_space[0]))
        observe(ident, lambda s: s['phase'] == 'transferring' and 0 < s['bytes_transferred'] < s['size'] // 2)
        remove_member(sibling_space, req)
        check('cross-node source membership revoke denies old status/cancel on both ingress nodes', denied(ident))
        # One different shared context remains; no owner impersonation.
        wait(lambda: main[0] in {s['id'] for s in listing(req, member_token).get(a_device, {}).get('shared_spaces', [])})
        check('source revoke preserves independent shared space and personal endpoints',
              a_device in listing(req, owner_token) and member_device in listing(peer_req, member_token)
              and not target.exists())

        finish_space = create_space('Synthetic distributed Finish revoke')
        add_device(finish_space, a_device, a_root, peer_req)
        finish_source = owner_root / 'cluster-finish-source.bin'
        with finish_source.open('wb') as f:
            f.truncate(128 * 1024 * 1024 + 29)
        finish_target = a_root / 'cluster-finish-target.bin'
        fin = start_copy(req, copy_args(member_device, finish_source, a_device, finish_target, dst_space=finish_space[0]))
        observe(fin, lambda s: s['phase'] == 'finishing')
        remove_member(finish_space, peer_req)
        check('cross-node destination Finish revoke denies old actor result and cancel at either ingress', denied(fin))
        wait(lambda: main[0] in {s['id'] for s in listing(peer_req, member_token).get(a_device, {}).get('shared_spaces', [])})
        check('destination Finish never leaves partial committed bytes',
              not finish_target.exists() or (finish_target.stat().st_size == finish_source.stat().st_size
                  and hash_file(finish_target) == hash_file(finish_source)))
        check('exact sibling shared authorization and actor personal endpoint remain',
              b_device in listing(req, member_token) and member_device in listing(peer_req, member_token))
    finally:
        for sid, path, member, rows in shares:
            for request_path, device, epoch in rows:
                req(request_path + '/cancel', obj={'device_id': device, 'share_epoch': epoch}, headers=ah)
            req(path + '/remove', obj={'account_id': member}, headers=ah)
        if member_device:
            peer_req('/device/revoke', obj={'device_id': member_device}, headers=bh)
        for process in (child_runtime, child_pair):
            if process is not None and process.poll() is None:
                stop(process)
        if child_runtime is not None:
            wait(lambda: control_b('status')['connections'] == before_b, seconds=20)
