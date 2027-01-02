"""Real HTTPS path split, PostgreSQL/NATS, exact native Agent fixture.
All IDs, commands and files are disposable. Production hosts are forbidden.
"""
import hashlib,http.client,json,os,pathlib,re,secrets,select,shlex,ssl,subprocess,tempfile,time,urllib.parse,uuid

def exercise(request,business_a,business_b,connection_req,issuer,ca,cookie,csrf,foreign_cookie,foreign_csrf,owner,sibling,member,share_email,
             control_a,control_b,connection_status,gateway,replace,check,pending_login,mixed_unified_probe,connection_control,replace_connection,renew_tokens):
    assert os.geteuid()!=0 and issuer.startswith('https://localhost:')
    binary=pathlib.Path(os.environ['AIC_FILE_TRANSFER_AGENT']).resolve()
    pg=os.environ['AIC_TEST_PG_CONTAINER']
    assert re.fullmatch('[a-f0-9]{64}',pg)
    database=urllib.parse.urlsplit(os.environ['AIC_TEST_CLUSTER_PG_URL']).path.lstrip('/')
    assert database in ('aic_cluster_plane','aic_cluster_plane_single','aic_cluster_handoff','aic_cluster_legacy_plane','aic_cluster_plane_dynamic')
    legacy_split=os.environ.get('AIC_TEST_LEGACY_SPLIT_ONLY')=='1'
    assert legacy_split==(database=='aic_cluster_legacy_plane')
    env={k:v for k,v in os.environ.items() if not k.startswith('AIC_')}|{'AIC_TLS_CA':str(ca)}
    if os.environ.get('AIC_TEST_SHARED_CLUSTER')=='1':env['AIC_TEST_SHARED_SPACE']='1'
    headers={'Cookie':cookie,'Origin':issuer,'X-AIC-CSRF':csrf}
    foreign_headers={'Cookie':foreign_cookie,'Origin':issuer,'X-AIC-CSRF':foreign_csrf}
    def device_credential_request(requester,path,device,receipt,revoked):
        token=json.loads(receipt)['device_token']
        request_id=str(uuid.uuid4())
        status,body,_=requester(path,obj={'device_id':device,'request_id':request_id},headers={'Authorization':'Bearer '+token})
        return status==200 and body=={'device_id':device,'request_id':request_id,'revoked':revoked}

    def native_ctl(prefix,flag,expected):
        result=subprocess.run([str(prefix/'agent'),'remote',flag,'--prefix',str(prefix)],env=env,capture_output=True,timeout=20)
        return result.returncode==0 and expected in result.stdout+result.stderr
    def rpc(token,name,args,requester=request,expect_error=False):
        status,body,_=requester('/mcp',obj={'jsonrpc':'2.0','id':73,'method':'tools/call','params':{'name':name,'arguments':args}},headers={'Authorization':'Bearer '+token,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
        if status==200 and 'raw' in body:
            body=next(json.loads(x[6:]) for x in body['raw'].splitlines() if x.startswith('data: ') and json.loads(x[6:]).get('id')==73)
        assert status==200 and 'result' in body,(status,body)
        result=body['result'];assert bool(result.get('isError',False))==expect_error,result
        return result
    def complete(token,result):
        deadline=time.monotonic()+25
        while result.get('structuredContent',{}).get('status') in ('pending','executing') and time.monotonic()<deadline:
            call_id=result['structuredContent']['call_id'];uuid.UUID(call_id)
            try:result=rpc(token,'get_tool_result',{'call_id':call_id})
            except AssertionError:
                query=f"SELECT d.id,d.device_id,d.node_id,d.generation,d.fence,d.phase,r.status FROM aic_cluster.dispatches d LEFT JOIN aic_relay.remote_calls r ON r.id=d.id WHERE d.id='{call_id}'"
                diagnostic=subprocess.run(['docker','exec',pg,'psql','-XAt','-U','aic_ci','-d',database,'-c',query],text=True,capture_output=True,timeout=5)
                print('Exact deferred retrieval diagnostic',call_id,diagnostic.stdout.strip(),diagnostic.stderr.strip(),connection_status(),gateway.statuses(),flush=True)
                raise
            time.sleep(.05)
        meta=result.get('structuredContent',{})
        if 'call_id' in meta:
            assert meta.get('status')=='completed' and isinstance(meta.get('result'),dict),result
            result=meta['result']
        assert not result.get('isError',False),result
        return result
    def info(name,args):
        return json.loads(rpc(owner,name,args)['content'][0]['text'])
    def wait_transfer(ident,phase):
        deadline=time.monotonic()+25
        while time.monotonic()<deadline:
            row=info('file_transfer_status',{'transferId':ident})
            if row['phase']==phase:return row
            assert row['phase'] not in ('failed','cancelled'),row
            time.sleep(.1)
        raise AssertionError('transfer did not complete')
    def exact_route(device,required=True):
        uuid.UUID(device)
        query=f"SELECT node_id,generation,fence FROM aic_cluster.device_routes WHERE device_id='{device}' AND ready AND expires_at>clock_timestamp()"
        result=subprocess.check_output(['docker','exec',pg,'psql','-XAt','-U','aic_ci','-d',database,'-c',query],text=True,timeout=5).strip()
        if not result and not required:return None
        parts=result.split('|')
        assert len(parts)==3 and uuid.UUID(parts[0]) and uuid.UUID(parts[1]) and int(parts[2])>0,result
        return result
    check('split gateway denies internal endpoints',request('/internal/retained-result/00000000-0000-0000-0000-000000000000/1',obj={})[0]==403)
    check('business listener rejects agent route before handshake',business_a('/agent')[0]==404 and business_b('/agent')[0]==404)
    business_paths=('/','/product','/operator','/operator-api/session','/devices','/install/linux.sh','/.well-known/oauth-authorization-server')
    if not legacy_split:
        check('connection listener refuses business API and public install',all(connection_req(path)[0]==404 for path in business_paths))
    for worker in (request,business_a,business_b):
        status,body,_=worker('/product')
        assert status==200 and 'AI Commander' in body['raw'] and '/product/site.js' in body['raw'] and 'console-root' not in body['raw']
        assert worker('/')[0]==200 and worker('/product/site.css')[0]==200 and worker('/product/site.js')[0]==200
    check('public product and legacy console ingress reach business services only',True)
    with tempfile.TemporaryDirectory(prefix='aic-plane-native-') as td:
        root=pathlib.Path(td);root.chmod(0o700)
        processes=[]
        call_connections=[]
        paired=[]
        sha=hashlib.sha256(binary.read_bytes()).hexdigest()
        stable_count=len(connection_status())
        assert stable_count in (1,2)
        def pair_native(device_root,name):
            prefix=device_root/'installed'
            subprocess.run([str(binary),'install','--prefix',str(prefix),'--sha256',sha,'--relay',issuer,'--root',str(device_root),'--name',name,'--access-mode','os-user','--confirm-os-user-access','--allow-remote-https'],env=env,capture_output=True,check=True,timeout=30)
            exe=prefix/'agent'
            pair=subprocess.Popen([str(exe),'remote','--pair-os-user','--prefix',str(prefix)],env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0)
            processes.append(pair)
            content=b'';codes=[];deadline=time.monotonic()+20
            while time.monotonic()<deadline:
                if select.select([pair.stdout],[],[],max(0,deadline-time.monotonic()))[0]:
                    assert pair.poll() is None
                    content+=os.read(pair.stdout.fileno(),4096)
                    codes=re.findall(rb'^Pairing code: ([A-F0-9]{12})\r?$',content,re.MULTILINE)
                    if codes:break
            assert len(codes)==1
            code=codes[0].decode()
            assert request('/device/verify',obj={'user_code':code},headers=headers)[0]==200
            assert request('/device/approve',obj={'user_code':code},headers=headers)[0]==200
            pair.communicate(timeout=20);assert pair.returncode==0
            before=(prefix/'os-user-pair.json').read_bytes()
            device=json.loads(before)['device_id'];uuid.UUID(device)
            # Follow the installer sequence on both signed and development Agents.
            # Verify must prove the pending grant without activating the device.
            def assert_dormant():
                query=("SELECT b.wire_pending, (SELECT count(*) FROM aic_cluster.device_routes r WHERE r.device_id=b.device_id) "
                       "FROM aic_relay.device_bindings b JOIN aic_relay.devices d ON d.id=b.device_id "
                       f"WHERE b.device_id='{device}' AND d.revoked=0")
                state=subprocess.check_output(['docker','exec',pg,'psql','-XAt','-U','aic_ci','-d',database,'-c',query],text=True,timeout=5)
                assert state.strip()=='1|0', 'expected pending binding and no route'
                status,rows,_=request('/devices',headers=headers)
                assert status==200 and any(r['id']==device and r['status']=='offline' for r in rows)
                assert (prefix/'os-user-pair.json').read_bytes()==before
            assert_dormant()
            verified=native_ctl(prefix,'--verify-os-user',b'Dormant grant verified.')
            assert_dormant()
            check('native Verify succeeds without activation, route or receipt change',verified)
            native=subprocess.Popen([str(exe),'remote','--resume-os-user','--prefix',str(prefix)],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            processes.append(native)
            deadline=time.monotonic()+20
            while time.monotonic()<deadline:
                status,rows,_=request('/devices',headers=headers)
                if status==200 and any(r['id']==device and r['status']=='online' for r in rows):break
                time.sleep(.1)
            assert status==200 and any(r['id']==device and r['status']=='online' for r in rows)
            return device,prefix,before,native,exact_route(device)
        def both_stable():
            rows=connection_status()
            return all(x['service_role']=='connection' and x['connections']==1 and x['ready'] and x['routable_connections']==1 for x in rows) and len(rows)==len(paired) and all(exact_route(device)==route and proc.poll() is None and (prefix/'os-user-pair.json').read_bytes()==before for device,prefix,before,proc,route in paired)
        def standby_exercise():
            nonlocal owner,sibling
            assert stable_count==2 and database=='aic_cluster_handoff'
            # Fresh pairings prevent old test contexts from accidentally
            # proving quiescence. One is idle; the second owns a live
            # terminal and an incrementally uploaded file.
            owner,sibling,_,_=renew_tokens()
            idle_root=root/'standby-idle';idle_root.mkdir(mode=0o700)
            busy_root=root/'standby-busy';busy_root.mkdir(mode=0o700)
            gateway.admin_state('stable2','drain')
            try:
                idle_id,idle_prefix,idle_before,idle_proc,idle_route=pair_native(idle_root,'standby-idle')
                busy_id,busy_prefix,busy_before,busy_proc,busy_route=pair_native(busy_root,'standby-busy')
            finally:gateway.admin_state('stable2','ready')
            old_node,new_node=connection_status()
            assert idle_route.split('|')[0]==busy_route.split('|')[0]==old_node['node']
            assert old_node['routable_connections']==2 and new_node['routable_connections']==0
            # The peer remains healthy in PostgreSQL, but the public
            # route to its WSS is intentionally unavailable. A negotiated
            # preflight failure must not cause the old Agent to disconnect.
            gateway.admin_state('stable2','drain')
            assert connection_control(0,'begin',new_node['node'])['ok']
            gateway.wait('stable1','DOWN')
            assert connection_control(0,'handoff',new_node['node'])['ok']
            deadline=time.monotonic()+20
            while time.monotonic()<deadline:
                rows=connection_status()
                if rows[0]['handoff_busy']>old_node['handoff_busy']:break
                time.sleep(.1)
            check('failed standby preflight never closes either old Agent',rows[0]['handoff_busy']>old_node['handoff_busy'] and exact_route(idle_id)==idle_route and exact_route(busy_id)==busy_route and idle_proc.poll() is None and busy_proc.poll() is None)
            # Keep target unavailable until the source cancels; otherwise a
            # later probe could legitimately prepare a different socket.
            # Stop offering probes before opening source admission. If
            # another prepare is already in progress, wait for its exact
            # outcome; do not force the source up prematurely.
            deadline=time.monotonic()+20
            while time.monotonic()<deadline:
                cancelled=connection_control(0,'cancel',new_node['node'])
                if cancelled['ok']:break
                time.sleep(.05)
            assert cancelled['ok'],cancelled
            gateway.wait('stable1','UP')
            gateway.admin_state('stable2','ready')
            # Both sessions were retained during the unavailable-peer
            # test; its abort must not move a device.
            assert exact_route(idle_id)==idle_route and exact_route(busy_id)==busy_route
            old_node,new_node=connection_status()
            fresh_marker=secrets.token_hex(16);finished_file=busy_root/'terminal-marker'
            cmd='sleep 16; printf %s '+shlex.quote(fresh_marker)+' >> '+shlex.quote(str(finished_file))+'; printf %s '+shlex.quote(fresh_marker)
            started=complete(sibling,rpc(sibling,'start_process',{'deviceId':busy_id,'command':cmd,'timeout_ms':6000}))
            terminal_pid=started.get('structuredContent',{}).get('pid')
            assert terminal_pid and started['structuredContent']['status']=='running',started
            active=info('prepare_file_upload',{'deviceId':busy_id,'path':str(busy_root/'handoff-file.bin')})
            body=os.urandom(256*1024);split=len(body)//2
            upload_path='/file-transfer/upload/'+active['transfer_id'];transfer_auth={'Authorization':active['authorization_header']}
            status,partial,_=request(upload_path,headers={**transfer_auth,'Content-Range':f'bytes 0-{split-1}/{len(body)}'},binary=body[:split]);assert status==202 and partial['offset']==split
            assert connection_control(0,'begin',new_node['node'])['ok']
            gateway.wait('stable1','DOWN')
            assert connection_control(0,'handoff',new_node['node'])['ok']
            # Existing and *new* normal operations on the authenticated
            # old connection continue while the old worker drains.
            check('old connection cannot seal while native terminal/file active',not connection_control(0,'finish',new_node['node'])['ok'] and exact_route(busy_id)==busy_route)
            status,rest,_=request(upload_path,headers={**transfer_auth,'Content-Range':f'bytes {split}-{len(body)-1}/{len(body)}'},binary=body[split:]);assert status in (200,202),rest
            row=wait_transfer(active['transfer_id'],'completed')
            transfer_finished_at=time.monotonic()
            check('active file transfer survives connection drain byte-exact',row['sha256']==hashlib.sha256(body).hexdigest() and (busy_root/'handoff-file.bin').read_bytes()==body and exact_route(busy_id)==busy_route)
            read=complete(owner,rpc(owner,'get_file_info',{'deviceId':busy_id,'path':str(busy_root/'handoff-file.bin')}))
            check('new call still accepted on exact draining old connection',not read.get('isError',False) and exact_route(busy_id)==busy_route)
            # Let a completed child become idle according to old v1, then
            # prove retained output is still accessible and v2 refuses
            # clearing it. No fixture retention timeout is shortened.
            deadline=time.monotonic()+35
            while not finished_file.exists() and time.monotonic()<deadline:time.sleep(.1)
            assert finished_file.read_text()==fresh_marker
            deadline=time.monotonic()+40
            while time.monotonic()<deadline:
                rows=connection_status()
                if rows[1]['standby_promoted']>new_node['standby_promoted'] and rows[0]['handoff_busy']>old_node['handoff_busy']:break
                time.sleep(.15)
            idle_new=exact_route(idle_id);rows=connection_status()
            check('idle Agent preconnected and promoted same WSS on live distinct worker with higher fence',
                  rows[1]['standby_prepared']>new_node['standby_prepared'] and rows[1]['standby_promoted']>new_node['standby_promoted']
                  and idle_new.split('|')[0]==new_node['node'] and int(idle_new.split('|')[2])>int(idle_route.split('|')[2])
                  and idle_proc.poll() is None and (idle_prefix/'os-user-pair.json').read_bytes()==idle_before)
            check('old completed-but-unread terminal blocks migration without destroying output',rows[0]['handoff_busy']>old_node['handoff_busy'] and exact_route(busy_id)==busy_route and busy_proc.poll() is None)
            output=complete(sibling,rpc(sibling,'read_process_output',{'deviceId':busy_id,'pid':terminal_pid,'timeout_ms':1000}))
            check('retained terminal output and exact native side effect survive connection drain',fresh_marker in json.dumps(output) and finished_file.read_text()==fresh_marker and exact_route(busy_id)==busy_route)
            # Gracefully abort rather than force a live/retained resource
            # cleanup. The migrated idle Agent stays on the new owner.
            deadline=time.monotonic()+15
            while time.monotonic()<deadline:
                cancelled=connection_control(0,'cancel',new_node['node'])
                if cancelled['ok']:break
                time.sleep(.1)
            check('operator safely aborts blocked connection replacement',cancelled['ok'] and cancelled['ready'] and exact_route(busy_id)==busy_route and exact_route(idle_id)==idle_new)
            gateway.wait('stable1','UP')
            # Reverse handoff on the clean B owner while the retained
            # terminal/file receipt remains available on A. This proves a
            # real connection worker replacement without discarding either.
            assert connection_control(1,'begin',old_node['node'])['ok']
            gateway.wait('stable2','DOWN')
            assert connection_control(1,'handoff',old_node['node'])['ok']
            deadline=time.monotonic()+35
            idle_back=None
            while time.monotonic()<deadline:
                candidate=exact_route(idle_id,required=False)
                if candidate and candidate.split('|')[0]==old_node['node'] and candidate!=idle_new:
                    idle_back=candidate;break
                time.sleep(.1)
            check('idle Agent reverse handoff B to A while busy peer stays on original route',idle_back is not None and int(idle_back.split('|')[2])>int(idle_new.split('|')[2]) and exact_route(busy_id)==busy_route)
            deadline=time.monotonic()+25
            while time.monotonic()<deadline:
                sealed=connection_control(1,'finish',old_node['node'])
                if sealed['ok']:break
                assert exact_route(busy_id)==busy_route and idle_proc.poll() is None and busy_proc.poll() is None
                time.sleep(.3)
            assert sealed['ok'] and sealed['phase']=='sealed' and sealed['ingress_quiescent'],sealed
            fresh=replace_connection(1,new_node['node'])
            check('actual B connection worker replaced while existing native sessions on A retain exact generations',fresh['node']!=new_node['node'] and fresh['ready'] and exact_route(idle_id)==idle_back and exact_route(busy_id)==busy_route and busy_proc.poll() is None)
            check('authorized transfer receipt still readable after peer replacement',info('file_transfer_status',{'transferId':active['transfer_id']})['sha256']==hashlib.sha256(body).hexdigest())
            # Now drain A again and wait the *real*, unchanged native resource
            # and transfer status leases. No test-only time acceleration,
            # expiry mutation, revocation or result-cache deletion. Keep the
            # exact OAuth families active while the resources age normally.
            assert connection_control(0,'begin',fresh['node'])['ok']
            gateway.wait('stable1','DOWN')
            assert connection_control(0,'handoff',fresh['node'])['ok']
            start_wait=time.monotonic();deadline=start_wait+670;next_refresh=start_wait
            busy_final=None;idle_final=None;receipt_checked=False;sealed=None
            gap_since={}
            while time.monotonic()<deadline:
                now=time.monotonic()
                if now>=next_refresh:
                    owner,sibling,_,_=renew_tokens();next_refresh=now+45
                for device_id,original in ((busy_id,busy_route),(idle_id,idle_back)):
                    current=exact_route(device_id,required=False)
                    if current is None:
                        gap_since.setdefault(device_id,now)
                        assert now-gap_since[device_id]<8,'planned route promotion did not recover within bound'
                    else:
                        gap_since.pop(device_id,None)
                        if current!=original:
                            assert current.split('|')[0]==fresh['node'] and int(current.split('|')[2])>int(original.split('|')[2]),current
                            if device_id==busy_id:busy_final=current
                            else:idle_final=current
                assert idle_proc.poll() is None and busy_proc.poll() is None
                assert (idle_prefix/'os-user-pair.json').read_bytes()==idle_before and (busy_prefix/'os-user-pair.json').read_bytes()==busy_before
                status=connection_control(0,'status')
                if busy_final and status['retained_transfer_statuses'] and not receipt_checked:
                    row=info('file_transfer_status',{'transferId':active['transfer_id']})
                    check('old connection retains authorized completed upload status after native route migrated',row['phase']=='completed' and row['sha256']==hashlib.sha256(body).hexdigest())
                    receipt_checked=True
                sealed=connection_control(0,'finish',fresh['node'])
                if sealed['ok']:break
                if int(now-start_wait)%60<5:
                    print('WAIT real connection blockers',json.dumps({k:status[k] for k in ('connections','routable_connections','calls','sessions','transfers','pending_handoffs','retained_families','retained_results','retained_transfer_statuses')}),flush=True)
                time.sleep(4)
            check('normal real lease expiry permits final seal without indefinite retention',sealed is not None and sealed['ok'] and sealed['phase']=='sealed' and sealed['ingress_quiescent'] and sealed['connections']==0 and sealed['retained_transfer_statuses']==0 and sealed['pending_handoffs']==0 and sealed['retained_families']==0 and time.monotonic()-transfer_finished_at>=580 and busy_final and idle_final and receipt_checked)
            assert exact_route(busy_id)==busy_final and exact_route(idle_id)==idle_final
            rpc(owner,'file_transfer_status',{'transferId':active['transfer_id']},expect_error=True)
            final_a=replace_connection(0,old_node['node'])
            check('old A replaced only after real retained resources expire; both existing Agents still online',final_a['node']!=old_node['node'] and final_a['ready'] and exact_route(busy_id)==busy_final and exact_route(idle_id)==idle_final)
            read=complete(owner,rpc(owner,'read_file',{'deviceId':busy_id,'path':str(finished_file)}))
            check('post-replacement native read verifies unchanged exact terminal marker and uploaded bytes',fresh_marker in json.dumps(read) and finished_file.read_text()==fresh_marker and (busy_root/'handoff-file.bin').read_bytes()==body)
            # Normal handoff keeps both processes alive; actual owner
            # revocation must terminate only the revoked process.
            assert busy_proc.poll() is None and idle_proc.poll() is None
            st,_,_=request('/device/revoke',obj={'device_id':busy_id},headers=headers);assert st==200
            busy_proc.wait(timeout=30)
            check('revocation after successful standby handoff exits only the targeted Agent',
                  exact_route(busy_id,required=False) is None and idle_proc.poll() is None
                  and exact_route(idle_id)==idle_final
                  and (busy_prefix/'os-user-pair.json').read_bytes()==busy_before)
            st,_,_=request('/device/revoke',obj={'device_id':idle_id},headers=headers);assert st==200
            idle_proc.wait(timeout=30)
            check('second revoked Agent exits and loses its routable lease',
                  exact_route(idle_id,required=False) is None
                  and (idle_prefix/'os-user-pair.json').read_bytes()==idle_before)
        def legacy_split_exercise():
            assert stable_count==2
            assert subprocess.check_output([str(binary),'version'],text=True).strip()=='AI Commander v0.6.0'
            first,second=connection_status()
            assert first['service_role']=='unified' and second['service_role']=='connection'
            gateway.admin_state('stable2','drain')
            try:
                ident,prefix,receipt,native,route=pair_native(root,'signed-legacy-split')
            finally:gateway.admin_state('stable2','ready')
            assert route.split('|')[0]==first['node']
            marker=secrets.token_hex(16);path=root/'legacy-read-only.txt';path.write_text(marker)
            def read(worker):
                result=complete(owner,rpc(owner,'read_file',{'deviceId':ident,'path':str(path)},requester=worker))
                assert marker in json.dumps(result) and path.read_text()==marker
            read(business_a)
            check('published signed v0.6.0 paired on unified owner reaches real ordinary MCP through business role',True)
            def move(source,target,source_node,target_node,previous):
                assert connection_control(source,'begin',target_node)['ok']
                gateway.wait(f'stable{source+1}','DOWN')
                assert connection_control(source,'handoff',target_node)['ok']
                deadline=time.monotonic()+45;next_route=None
                while time.monotonic()<deadline:
                    candidate=exact_route(ident,required=False)
                    if candidate and candidate.split('|')[0]==target_node and candidate!=previous:
                        next_route=candidate;break
                    assert native.poll() is None
                    time.sleep(.15)
                assert next_route and int(next_route.split('|')[2])>int(previous.split('|')[2]),next_route
                assert native.poll() is None and (prefix/'os-user-pair.json').read_bytes()==receipt
                deadline=time.monotonic()+45
                while time.monotonic()<deadline:
                    sealed=connection_control(source,'finish',target_node)
                    if sealed['ok']:break
                    assert native.poll() is None
                    time.sleep(.25)
                assert sealed['ok'] and sealed['phase']=='sealed' and sealed['connections']==0 and sealed['routable_connections']==0 and sealed['ingress_quiescent'],sealed
                return next_route
            new_route=move(0,1,first['node'],second['node'],route)
            read(business_b)
            assert exact_route(ident)==new_route and connection_status()[1]['standby_promoted']==0
            check('old Agent ordinary read survives unified-to-connection migration, same PID and pairing and higher fence',True)
            fresh=replace_connection(0,first['node'])
            assert fresh['service_role']=='connection' and fresh['ready'] and fresh['node']!=first['node']
            check('replaced unified worker is now connection-only; old Agent remains on survivor',
                  exact_route(ident)==new_route and all(connection_req(path)[0]==404 for path in business_paths))
            final_route=move(1,0,second['node'],fresh['node'],new_route)
            read(business_a)
            check('old Agent reverse migration works between true split connection nodes without re-pair or standby claim',
                  exact_route(ident)==final_route and native.poll() is None and (prefix/'os-user-pair.json').read_bytes()==receipt and connection_status()[0]['standby_promoted']==0)
            # The same signed old Agent just stayed alive over two planned
            # handoffs. An explicit owner revocation is not a retryable drain.
            assert request('/device/revoke',obj={'device_id':ident},headers=headers)[0]==200
            native.wait(timeout=30)
            check('signed legacy Agent exits after true revocation, unlike planned handoff',
                  exact_route(ident,required=False) is None
                  and (prefix/'os-user-pair.json').read_bytes()==receipt)
        try:
            if legacy_split:
                legacy_split_exercise()
                return
            if os.environ.get('AIC_TEST_STANDBY_ONLY')=='1':
                standby_exercise()
                return
            # Both workers are normally ready; pin only this initial fixture
            # traffic to blue so we can prove the exact old OAuth/request owner.
            gateway.admin_state('b','drain')
            if stable_count==2:gateway.admin_state('stable2','drain')
            try:
                paired.append(pair_native(root,'split-plane-fixture'))
            finally:
                if stable_count==2:gateway.admin_state('stable2','ready')
            device,prefix,before,native,route=paired[0]
            connection=connection_status()[0]
            check('real Agent binds exactly to independent connection service',connection['service_role']=='connection' and connection['connections']==1 and route.split('|')[0]==connection['node'] and control_a('status')['connections']==0 and control_a('status')['service_role']=='business' and control_b('status')['connections']==0 and control_b('status')['service_role']=='business')
            if stable_count==2:
                second_root=root/'second-device';second_root.mkdir(mode=0o700)
                gateway.admin_state('stable1','drain')
                try:
                    paired.append(pair_native(second_root,'split-plane-fixture-2'))
                finally:
                    gateway.admin_state('stable1','ready')
                second,second_prefix,second_before,second_native,second_route=paired[1]
                check('two real Agents use distinct stable nodes and generations',second!=device and route.split('|')[0]!=second_route.split('|')[0] and second_route.split('|')[0]==connection_status()[1]['node'] and both_stable())
                second_marker=second_root/'preflight.txt';second_marker.write_text('second stable route')
                read=complete(owner,rpc(owner,'read_file',{'deviceId':second,'path':str(second_marker)}))
                assert 'second stable route' in json.dumps(read)

            if os.environ.get('AIC_TEST_SCOPED_DYNAMIC_CLUSTER')=='1':
                assert database=='aic_cluster_plane_dynamic' and stable_count==2 and share_email
                gateway.admin_state('b','ready')
                def post(worker,path,obj,who=headers):return worker(path,obj=obj,headers=who)
                def wait(test):
                    deadline=time.monotonic()+45
                    while time.monotonic()<deadline:
                        if test():return
                        time.sleep(.2)
                    raise AssertionError('dynamic 2+2 confirmation timed out')
                owner_id=request('/admin/session',headers=headers)[1]['dynamic_scope_owner_id']
                st,space,_=post(business_a,'/account/shared-spaces',{'name':'2+2 dynamic scope'});assert st==200;sid=space['id'];sp='/account/shared-spaces/'+sid;scope='/shared-spaces/'+sid
                st,invite,_=post(business_a,sp+'/invite',{'email':share_email});assert st==200
                assert post(business_b,'/account/shared-spaces/accept',{'token':invite['token']},foreign_headers)[0]==200
                member_id=business_b(sp+'/members',headers=headers)[1]['members'][0]['account_id']
                st,g,_=post(business_a,'/device-groups/create',{'name':'Dynamic root'});assert st==200;group=g['id']
                st,g,_=post(business_b,'/device-groups/create',{'name':'Dynamic leaf','parent_id':group});assert st==200;leaf=g['id']
                assert post(business_a,'/device-groups/assign',{'device_id':device,'group_id':leaf})[0]==200
                rule={'snapshot_device_ids':[],'dynamic_directory_ids':[group],'excluded_device_ids':[]}
                def publish(worker,target):
                    draft=scope+'/scope-drafts/'+target;effect=scope+'/scope-effective/'+target
                    d=worker(draft,headers=headers)[1]['draft'];e=worker(effect,headers=headers)[1]
                    assert post(worker,draft,{'target_epoch':d['target_epoch'],'revision':d['revision'],'rule':rule})[0]==200
                    payload={'target_epoch':d['target_epoch'],'draft_revision':d['revision']+1,'applied_revision':e['applied_revision']}
                    assert post(worker,effect,payload)[0]==200
                publish(business_a,owner_id);publish(business_b,member_id)
                def listing(worker):return {r['id']:r for r in json.loads(rpc(member,'list_devices',{},requester=worker)['content'][0]['text'])}
                assert device not in listing(business_a) and second not in listing(business_b)
                from shared_owner_managed import await_owner_managed_receipt
                st,receipt,_=post(business_b,scope+'/device-requests',{'device_id':device});assert st==200
                await_owner_managed_receipt(prefix,sid,receipt['share_epoch'],lambda test,seconds=45:wait(test))
                wait(lambda:device in listing(business_a) and device in listing(business_b))
                check('dynamic 2+2 exact native receipt from connection node visible via both business workers',listing(business_a)[device]['group_path']==['Dynamic root','Dynamic leaf'] and both_stable())
                assert post(business_b,'/device-groups/assign',{'device_id':second,'group_id':group})[0]==200
                e=business_a(scope+'/scope-effective/'+member_id,headers=headers)[1]
                check('dynamic 2+2 future second node device pending until local receipt',second in e['pending_device_ids'] and second not in listing(business_b))
                st,receipt,_=post(business_a,scope+'/device-requests',{'device_id':second});assert st==200
                await_owner_managed_receipt(second_prefix,sid,receipt['share_epoch'],lambda test,seconds=45:wait(test))
                wait(lambda:second in listing(business_a) and second in listing(business_b))
                check('dynamic 2+2 second connection node receipt reconciles without re-pair',both_stable() and listing(business_b)[second]['group_path']==['Dynamic root'])
                # Exact runtime calls use the separate stable nodes, not the
                # business workers' local connection caches.
                proof=root/'dynamic-proof.txt';proof.write_text('synthetic dynamic split scope')
                read=complete(member,rpc(member,'read_file',{'deviceId':device,'space_id':sid,'path':str(proof)},requester=business_b))
                assert 'synthetic dynamic split scope' in json.dumps(read)
                read=complete(member,rpc(member,'read_file',{'deviceId':second,'space_id':sid,'path':str(second_marker)},requester=business_a))
                assert 'second stable route' in json.dumps(read)
                assert post(business_b,'/device-groups/delete',{'group_id':leaf})[0]==200
                assert device not in listing(business_a) and device not in listing(business_b)
                rpc(member,'read_file',{'deviceId':device,'space_id':sid,'path':str(proof)},requester=business_a,expect_error=True)
                check('dynamic 2+2 precise directory revoke denies old scope on both business workers, preserves sibling WSS',second in listing(business_a) and second in listing(business_b) and both_stable())
                # Database-level new compatibility gate must reject a static-
                # capable old registration even though both native WSS live.
                old=str(uuid.uuid4());query=f"INSERT INTO aic_cluster.nodes(id,phase,expires_at,scoped_static_v1) VALUES('{old}','starting',clock_timestamp()+INTERVAL '30 seconds',TRUE)"
                refusal=subprocess.run(['docker','exec',pg,'psql','-X','-v','ON_ERROR_STOP=1','-U','aic_ci','-d',database,'-c',query],capture_output=True,text=True,timeout=10)
                check('dynamic 2+2 database rejects old static-only node registration',refusal.returncode!=0 and 'obsolete Cloud cannot register or renew after dynamic activation' in refusal.stderr)
                return

            # B started before pairing: status and rename must read durable
            # state instead of requiring its nonexistent local Agent cache.
            check('pre-existing business worker returns exact durable status for new Agent',
                  device_credential_request(business_b,'/device/status',device,before,False))
            check('wrong bearer cannot claim another device status',
                  business_b('/device/status',obj={'device_id':device,'request_id':str(uuid.uuid4())},headers={'Authorization':'Bearer '+'A'*43})[0]==401)
            check('foreign account cannot manage a device on either business worker',
                  all(business_b(route_name,obj=payload,headers=foreign_headers)[0]==404 for route_name,payload in (
                      ('/device/rename',{'device_id':device,'alias':'foreign'}),
                      ('/device/disconnect',{'device_id':device}),
                      ('/device/revoke',{'device_id':device}))))
            check('owner rename on non-owning business worker persists',business_b('/device/rename',obj={'device_id':device,'alias':'split-new-name'},headers=headers)[0]==200)
            status,rows,_=business_a('/devices',headers=headers)
            check('renamed device is visible on another business worker with unchanged WSS',
                  status==200 and any(x['id']==device and x['device_name']=='split-new-name' for x in rows) and both_stable())
            if stable_count==2:
                check('durable name conflict across business workers is refused',
                      business_a('/device/rename',obj={'device_id':second,'alias':'split-new-name'},headers=headers)[0]==409)
                check('second Agent exact status authenticates on business worker',
                      device_credential_request(business_b,'/device/status',second,second_before,False))
            path=root/'file.bin';payload=os.urandom(512*1024);path.write_bytes(payload)
            preflight=root/'preflight.txt';preflight.write_text('split-plane preflight')
            # Account and support projections cannot rely on whichever
            # business worker happened to create the device or case.
            for worker in (business_a,business_b):
                who=rpc(owner,'who_am_i',{},requester=worker)['structuredContent']['usage']
                check('business worker who_am_i projects all live devices from durable routes',
                      who['available'] and who['paired_devices']==stable_count and who['online_devices']==stable_count)
            support=rpc(owner,'search_remote_support',{'kind':'problem','query':'device offline'})['structuredContent']['support_case_id']
            uuid.UUID(support)
            rpc(member,'read_remote_support_article',{'article_id':'device-offline','support_case_id':support},requester=business_b,expect_error=True)
            if stable_count==2:
                check('current unified deployment role coexists with split roles and routes real native work',
                      mixed_unified_probe(device,owner,preflight,'split-plane preflight') and both_stable())
            usage_before=info('get_monthly_usage',{})['used']
            read=complete(owner,rpc(owner,'read_file',{'deviceId':device,'path':str(preflight)}))
            assert 'split-plane preflight' in json.dumps(read)
            usage_after=json.loads(rpc(owner,'get_monthly_usage',{},requester=business_b)['content'][0]['text'])['used']
            check('one actual native read charged once in shared monthly usage',usage_after==usage_before+1)
            if stable_count==2:
                # Reproduce PG serializable admission vs route-heartbeat row
                # version conflict, on the real split business/connection
                # transport. Preserve exact route fields; the independent
                # transaction releases only once the actual admission SELECT
                # is observably blocked. One native side effect, one charge.
                from concurrent.futures import ThreadPoolExecutor
                admission_marker=secrets.token_hex(16)
                admission_file=root/'admission-exact-once'
                admission_cmd='printf %s '+shlex.quote(admission_marker)+' >> '+shlex.quote(str(admission_file))+'; printf %s '+shlex.quote(admission_marker)
                admission_usage_before=info('get_monthly_usage',{})['used']
                psql=['docker','exec','-i',pg,'psql','-XAtq','-v','ON_ERROR_STOP=1','-U','aic_ci','-d',database]
                writer=subprocess.Popen(psql,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,bufsize=1)
                try:
                    writer.stdin.write(f"BEGIN; UPDATE aic_cluster.device_routes SET expires_at=expires_at WHERE device_id='{device}'; SELECT pg_backend_pid();\n")
                    writer.stdin.flush()
                    assert select.select([writer.stdout],[],[],5)[0], 'disposable route writer did not start'
                    writer_pid=int(writer.stdout.readline().strip());assert writer_pid>0
                    with ThreadPoolExecutor(max_workers=1) as pool:
                        call=pool.submit(rpc,sibling,'start_process',{'deviceId':device,'command':admission_cmd,'timeout_ms':5000},business_b)
                        blocked=False
                        try:
                            deadline=time.monotonic()+3
                            while time.monotonic()<deadline:
                                query=("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() "
                                       "AND query LIKE 'SELECT device_id FROM aic_cluster.device_routes%' "
                                       f"AND {writer_pid}=ANY(pg_blocking_pids(pid)))")
                                blocked=subprocess.check_output(psql+['-c',query],text=True,timeout=5).strip()=='t'
                                if blocked:break
                                time.sleep(.02)
                        finally:
                            writer.stdin.write("COMMIT;\n\\q\n");writer.stdin.flush()
                            assert writer.wait(timeout=5)==0
                        assert blocked, 'actual native admission did not wait on the route writer'
                        result=complete(sibling,call.result(timeout=20))
                    check('actual serializable route conflict preserves exact-once native side effect and single quota charge',
                          admission_marker in json.dumps(result) and admission_file.read_text()==admission_marker and info('get_monthly_usage',{})['used']==admission_usage_before+1 and both_stable())
                finally:
                    if writer.poll() is None:writer.kill();writer.wait(timeout=5)
            # Share one live native device to real member B. Confirm status
            # through both business workers; neither owns the WSS.
            assert share_email
            st,space,_=request('/account/shared-spaces',obj={'name':'split-plane share'},headers=headers);assert st==200
            space_id=space['id'];space_path='/account/shared-spaces/'+space_id
            st,invite,_=request(space_path+'/invite',obj={'email':share_email},headers=headers);assert st==200 and not invite['sent']
            assert business_b('/account/shared-spaces/accept',obj={'token':invite['token']},headers=foreign_headers)[0]==200
            shared_path='/shared-spaces/'+space_id+'/devices'
            assert request(shared_path,headers=foreign_headers)[1]['devices']==[]
            assert request(shared_path,headers=headers)[0]==404
            st,share,_=request('/shared-spaces/'+space_id+'/device-requests',obj={'device_id':device},headers=headers);assert st==200
            def wait_condition(test,seconds=45):
                deadline=time.monotonic()+seconds
                while time.monotonic()<deadline:
                    if test():return
                    time.sleep(.2)
                raise AssertionError('shared presence fixture condition not reached')
            from shared_owner_managed import await_owner_managed_receipt
            await_owner_managed_receipt(prefix,space_id,share['share_epoch'],wait_condition)
            def member_confirmed(worker):
                status,body,_=worker(shared_path,headers=foreign_headers)
                assert status==200 and body['device_sharing_available']
                return any(row['device_id']==device and row['connection']=='confirmed' for row in body['devices'])
            wait_condition(lambda:member_confirmed(business_a) and member_confirmed(business_b))
            check('member browser confirms exact live share via both non-owning business workers',both_stable())
            shared_read=complete(member,rpc(member,'read_file',{'deviceId':device,'space_id':space_id,'path':str(preflight)}))
            assert 'split-plane preflight' in json.dumps(shared_read)
            # Device memory remains per account/device and survives cutover.
            if os.environ.get('AIC_TEST_DEVICE_MEMORY')=='1':
                for worker,hdr in ((business_a,headers),(business_b,foreign_headers)):
                    st,settings,_=worker('/account/device-memory',headers=hdr);assert st==200
                    if not settings['enabled']:
                        assert worker('/account/device-memory',obj={'revision':settings['revision'],'enabled':True},headers=hdr)[0]==200
                def memory(token,space=None,worker=request):
                    args={'deviceId':device,'query':''}
                    if space:args['spaceId']=space
                    return json.loads(rpc(token,'get_device_memory',args,requester=worker)['content'][0]['text'])
                initial=memory(owner)
                rpc(owner,'update_device_memory',{'deviceId':device,'settings_revision':initial['settings']['revision'],'revision':initial['revision'],'entries':[{'title':'split-plane note','content':'owner memory survives split'}]})
                check('member device memory stays independent before release',memory(member,space_id,worker=business_b)['entries']==[])
                # Distinct OAuth family on real business ingress; explicit
                # owner memory edit does not grant or leak to shared member.
                time.sleep(2.1)
                info_args={'deviceId':device,'path':str(preflight)}
                raw=complete(sibling,rpc(sibling,'read_file',info_args,requester=business_a))
                assert 'split-plane preflight' in json.dumps(raw) and 'Device memory context' not in json.dumps(raw)
                hints=[]
                for worker in (business_a,business_b,business_a,business_b):
                    result=complete(sibling,rpc(sibling,'get_file_info',info_args,requester=worker))
                    hints.extend(b['text'] for b in result.get('content',[]) if b.get('type')=='text' and b['text'].startswith('Device memory context'))
                assert len(hints)==1 and 'owner memory survives split' in hints[0],hints
                check('one private compact memory context across distinct business nodes, raw content unchanged',True)
                with tempfile.TemporaryDirectory(prefix='aic-split-verified-',dir=pathlib.Path.home()) as evidence:
                    directory=pathlib.Path(evidence)/'project-dir';directory.mkdir()
                    usage_before_auto=info('get_monthly_usage',{})['used']
                    listing=complete(owner,rpc(owner,'list_directory',{'deviceId':device,'path':str(directory)},requester=business_a))
                    assert not listing.get('isError')
                    wait_condition(lambda:any(e.get('title')=='Verified directory (automatic)' and str(directory) in e['preview'] for e in memory(owner,worker=business_b)['entries']))
                    assert info('get_monthly_usage',{})['used']==usage_before_auto+1
                    assert not any(str(directory) in e.get('preview','') for e in memory(member,space_id,worker=business_a)['entries'])
                    check('typed directory observation through separate business/connection services persists privately without extra charge',True)

            download=info('download_device_file',{'deviceId':device,'path':str(path)})
            wait_transfer(download['transfer_id'],'ready')
            upload=info('prepare_file_upload',{'deviceId':device,'path':str(root/'uploaded.bin')})
            up_path='/file-transfer/upload/'+upload['transfer_id']
            auth={'Authorization':upload['authorization_header']}
            half=len(payload)//2
            status,body,_=request(up_path,headers={**auth,'Content-Range':f'bytes 0-{half-1}/{len(payload)}'},binary=payload[:half])
            assert status==202 and body['offset']==half and not body['complete']
            marker=secrets.token_hex(16);started=root/'started';written=root/'exact-once'
            command='printf started > '+shlex.quote(str(started))+'; sleep 8; printf "%s\\n" '+shlex.quote(marker)+' >> '+shlex.quote(str(written))+'; printf %s '+shlex.quote(marker)
            # Persistent HTTPS request starts on blue before removing new ingress.
            port=urllib.parse.urlsplit(issuer).port
            def send_active(ident,dev,cmd):
                conn=http.client.HTTPSConnection('localhost',port,context=ssl.create_default_context(cafile=str(ca)),timeout=25)
                call_connections.append(conn)
                body=json.dumps({'jsonrpc':'2.0','id':ident,'method':'tools/call','params':{'name':'start_process','arguments':{'deviceId':dev,'command':cmd,'timeout_ms':15000}}}).encode()
                conn.request('POST','/mcp',body=body,headers={'Content-Type':'application/json','Authorization':'Bearer '+sibling,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
                return conn
            def accepted_process(conn,ident):
                accepted=conn.getresponse();raw=accepted.read().decode();conn.close()
                assert accepted.status==200,raw
                if raw.startswith('data: '):reply=next(json.loads(x[6:]) for x in raw.splitlines() if x.startswith('data: ') and json.loads(x[6:]).get('id')==ident)
                else:reply=json.loads(raw)
                call_id=reply['result'].get('structuredContent',{}).get('call_id')
                assert call_id and uuid.UUID(call_id)
                result=complete(sibling,reply['result'])
                proc_id=result.get('structuredContent',{}).get('pid');assert proc_id,result
                return proc_id,call_id
            conn=send_active(94,device,command)
            second_conn=None
            if stable_count==2:
                second_started=second_root/'started'
                second_written=second_root/'exact-once'
                second_cmd='printf started > '+shlex.quote(str(second_started))+'; sleep 8; printf "%s\\n" '+shlex.quote(marker)+' >> '+shlex.quote(str(second_written))+'; printf %s '+shlex.quote(marker)
                second_conn=send_active(95,second,second_cmd)
            deadline=time.monotonic()+6
            while time.monotonic()<deadline and not started.exists():time.sleep(.05)
            assert started.exists() and not written.exists()
            if stable_count==2:
                deadline=time.monotonic()+6
                while time.monotonic()<deadline and not second_started.exists():time.sleep(.05)
                assert second_started.exists() and not second_written.exists() and not written.exists()
            finish_login=pending_login()
            old=control_a('status');green=control_b('status')
            gateway.admin_state('b','ready')
            gateway.admin_state('a','drain')
            assert control_a('begin',green['node'])['ok']
            assert not control_a('handoff',green['node'])['ok']
            check('OAuth state created on blue finishes through green with canonical redirect',finish_login())
            proc_id,call_id=accepted_process(conn,94)
            expected_calls={call_id}
            if second_conn:
                second_pid,second_call_id=accepted_process(second_conn,95)
                expected_calls.add(second_call_id)
            deferred=json.loads(rpc(sibling,'list_remote_tool_calls',{'limit':50})['content'][0]['text'])
            check('green business lists exact durable deferred calls from stable owners',expected_calls <= {row['call_id'] for row in deferred})
            rpc(owner,'read_remote_support_article',{'article_id':'device-offline','support_case_id':support})
            check('support case created on blue is usable through green and share remains live',member_confirmed(request))
            if os.environ.get('AIC_TEST_DEVICE_MEMORY')=='1':
                check('green reads exact owner memory, member cannot inherit it',
                      'owner memory survives split' in memory(owner)['summary'] and memory(member,space_id)['entries']==[])
            check('accepted terminal response crosses business drain without retry',both_stable())
            if stable_count==2:gateway.admin_state('stable1','drain')
            try:
                # When two connection workers exist, send this second HTTP
                # range to the other worker while native WSS stays on stable1.
                status,body,_=request(up_path,headers={**auth,'Content-Range':f'bytes {half}-{len(payload)-1}/{len(payload)}'},binary=payload[half:])
                assert status==202 and body['offset']==len(payload) and body['complete']
            finally:
                if stable_count==2:gateway.admin_state('stable1','ready')
            row=wait_transfer(upload['transfer_id'],'completed')
            check('existing upload completes on stable plane during blue drain',row['sha256']==hashlib.sha256(payload).hexdigest() and (root/'uploaded.bin').read_bytes()==payload)
            dl_path='/file-transfer/download/'+download['transfer_id'];header={'Authorization':download['authorization_header']}
            status,body,_=request(dl_path,headers={**header,'Range':'bytes=1-1024'},binary_response=True)
            check('prepared download survives business cutover, byte exact',status==206 and body==payload[1:1025])
            deadline=time.monotonic()+25
            output=''
            while time.monotonic()<deadline:
                out=complete(sibling,rpc(sibling,'read_process_output',{'deviceId':device,'pid':proc_id,'timeout_ms':1000}))
                output+=json.dumps(out)
                if marker in output:break
                time.sleep(.1)
            check('same native process finishes exactly once through green',marker in output and written.read_text().splitlines()==[marker])
            if second_conn:
                deadline=time.monotonic()+20
                second_output=''
                while time.monotonic()<deadline:
                    out=complete(sibling,rpc(sibling,'read_process_output',{'deviceId':second,'pid':second_pid,'timeout_ms':1000}))
                    second_output+=json.dumps(out)
                    if marker in second_output:break
                    time.sleep(.1)
                check('second native process also finishes exactly once through green',marker in second_output and second_written.read_text().splitlines()==[marker] and both_stable())
            deadline=time.monotonic()+180
            while time.monotonic()<deadline:
                finished=control_a('finish',green['node'])
                if finished['ok']:break
                assert both_stable()
                time.sleep(1)
            assert finished['ok'] and finished['phase']=='sealed' and finished['ingress_quiescent'],finished
            fresh=replace(old['node'])
            check('blue replaced by fresh business process, no Agent owner generation/fence change',fresh['node']!=old['node'] and fresh['ready'] and fresh['connections']==0 and both_stable())
            # Ensure these public requests exercise the fresh incarnation.
            gateway.admin_state('b','drain')
            check('fresh business preserves exact shared browser confirmation and owner WSS',member_confirmed(request) and both_stable())
            deferred=json.loads(rpc(sibling,'list_remote_tool_calls',{'limit':50})['content'][0]['text'])
            check('fresh business lists exact earlier call identities',expected_calls <= {row['call_id'] for row in deferred})
            rpc(owner,'report_remote_support_outcome',{'support_case_id':support,'outcome':'resolved','resolution':'verified stable device'})
            if os.environ.get('AIC_TEST_DEVICE_MEMORY')=='1':
                check('fresh business preserves account-scoped memory', 'owner memory survives split' in memory(owner)['summary'])
            status,body,_=request(dl_path,headers=header,binary_response=True)
            check('prepared file remains accessible after business replacement',status==200 and body==payload)
            read=complete(owner,rpc(owner,'read_file',{'deviceId':device,'path':str(written)}))
            check('new business serves native operation without duplication or offline',marker in json.dumps(read) and written.read_text().splitlines()==[marker] and both_stable())
            if stable_count==2:
                # Verify the surviving paired second device remains operable
                # with unchanged route after the business instance is replaced.
                second_output=second_root/'second-exact-once'
                result=complete(sibling,rpc(sibling,'start_process',{'deviceId':second,'command':'printf %s '+shlex.quote(marker)+' >> '+shlex.quote(str(second_output)),'timeout_ms':5000}))
                check('new business reaches the second stable device exactly once',second_output.read_text()==marker and both_stable())
            # Device lifecycle is intentionally performed after the no-loss
            # generation assertions: explicit owner disconnect is expected to
            # close one live runtime, not caused by business replacement.
            check('fresh business worker still returns exact device credential status',
                  device_credential_request(request,'/device/status',device,before,False))
            st,body,_=request('/device/disconnect',obj={'device_id':device},headers=headers)
            assert st==200 and not body.get('isError',False),body
            assert native.wait(timeout=15)==0
            deadline=time.monotonic()+20
            while time.monotonic()<deadline:
                st,rows,_=request('/devices',headers=headers)
                if st==200 and any(r['id']==device and r['status']=='offline' for r in rows):break
                time.sleep(.1)
            check('owner disconnect through business closes exact remote WSS without re-pair/retry',
                  st==200 and any(r['id']==device and r['status']=='offline' for r in rows)
                  and (prefix/'os-user-pair.json').read_bytes()==before
                  and (stable_count==1 or exact_route(second)==second_route))
            st,shared_after,_=request(shared_path,headers=foreign_headers)
            check('stopped shared WSS is never falsely confirmed',st==200 and all(row['connection']!='confirmed' for row in shared_after['devices']))
            check('disconnect preserves credential (not revoked)',
                  device_credential_request(business_b,'/device/status',device,before,False)
                  and native_ctl(prefix,'--status-os-user-pair',b'Verified OS-user pairing status: paired.'))
            check('agent self-revoke routes through a different business worker',
                  device_credential_request(business_b,'/device/self-revoke',device,before,True))
            check('revoked exact credential can read its own receipt but not be reactivated',
                  device_credential_request(request,'/device/status',device,before,True)
                  and device_credential_request(request,'/device/self-revoke',device,before,True))
            check('existing Agent CLI recognizes revoked pairing and clears local credential on exact logout',
                  native_ctl(prefix,'--status-os-user-pair',b'Verified OS-user pairing status: revoked.')
                  and native_ctl(prefix,'--logout-os-user',b'Verified OS-user device revocation and local unpair.')
                  and not (prefix/'os-user-pair.json').exists())
            if stable_count==2:
                # Revoke a still-connected Agent from the *other* business
                # worker; exact durable authorization/fence closes its WSS.
                st,body,_=business_b('/device/revoke',obj={'device_id':second},headers=headers)
                assert st==200 and body.get('revoked') is True
                deadline=time.monotonic()+20
                while time.monotonic()<deadline:
                    st,rows,_=request('/devices',headers=headers)
                    if st==200 and all(r['id']!=second for r in rows) and connection_status()[1]['connections']==0:break
                    time.sleep(.1)
                check('owner revoke on business worker fences live second connection and preserves exact receipt',
                      st==200 and all(r['id']!=second for r in rows) and connection_status()[1]['connections']==0
                      and device_credential_request(request,'/device/status',second,second_before,True))
            gateway.admin_state('b','ready')
        finally:
            for conn in call_connections:conn.close()
            for p in reversed(processes):
                if p is not None and p.poll() is None:
                    p.terminate();p.wait(timeout=10)
