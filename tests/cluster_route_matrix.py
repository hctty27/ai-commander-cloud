"""Actual two named HTTPS servers, one native Agent, PostgreSQL and TLS NATS.
All credentials and files are disposable; only the synthetic fixture calls this.
"""
import base64,hashlib,json,os,pathlib,re,secrets,select,subprocess,tempfile,time,uuid,http.client,ssl,urllib.parse,shlex

def execute(req,peer_req,launch_peer,stop,issuer,resource,ca,A,Acsrf,B,Bcsrf,owner,sibling,foreign,client,check,control_a,control_b,gateway=None,gateway_req=None,replace_node=None,share_email=None,member_sibling=None,renew_tokens=None,http_connections=None,new_http_family=None,old_cloud_peer=None,cloud_memory=None,inspect_access=None):
    assert os.geteuid()!=0 and issuer.startswith('https://localhost:') and resource==issuer+'/mcp'
    binary=pathlib.Path(os.environ['AIC_FILE_TRANSFER_AGENT']).resolve()
    env={k:v for k,v in os.environ.items() if not k.startswith('AIC_')}|{'AIC_TLS_CA':str(ca)}
    if os.environ.get('AIC_TEST_SHARED_CLUSTER')=='1':env['AIC_TEST_SHARED_SPACE']='1'
    if os.environ.get('AIC_TEST_SHARED_CLUSTER_TRACE')=='1':env['AIC_TEST_SHARED_CLUSTER_TRACE']='1'
    ah={'Cookie':A,'Origin':issuer,'X-AIC-CSRF':Acsrf}
    bh={'Cookie':B,'Origin':issuer,'X-AIC-CSRF':Bcsrf}
    def rpc(request,token,name,args):
        method,params=('tools/list',{}) if name=='__catalog__' else ('tools/call',{'name':name,'arguments':args})
        st,b,_=request('/mcp',obj={'jsonrpc':'2.0','id':980,'method':method,'params':params},headers={'Authorization':'Bearer '+token,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
        if st==200 and 'raw' in b:
            b=next(v for v in (json.loads(x[6:]) for x in b['raw'].splitlines() if x.startswith('data: ')) if v.get('id')==980)
        assert st==200 and 'result' in b, f'cluster MCP request failed: {st}'
        return b['result']
    def completed(request,token,result):
        until=time.monotonic()+15
        while result.get("structuredContent",{}).get("status") in ("pending","executing") and time.monotonic()<until:
            result=rpc(request,token,"get_tool_result",{"call_id":result["structuredContent"]["call_id"]});time.sleep(.05)
        meta=result.get("structuredContent",{})
        if "call_id" in meta:
            assert meta.get("status") in ("completed","failed") and isinstance(meta.get("result"),dict),result
            return meta["result"]
        return result
    def ready(request,device):
        until=time.monotonic()+20
        while time.monotonic()<until:
            st,rows,_=request('/devices',headers=ah)
            if st==200 and any(r['id']==device and r['status']=='online' for r in rows):return
            time.sleep(.1)
        raise AssertionError('cluster native device never advertised ready')
    mixed_old_only=os.environ.get('AIC_TEST_CLUSTER_MIXED_OLD_ONLY')=='1'
    if mixed_old_only:assert gateway and old_cloud_peer is not None
    peer=None;pair=None;agent=None
    with tempfile.TemporaryDirectory(prefix='aic-cluster-native-') as td:
        root=pathlib.Path(td)
        if os.environ.get('AIC_TEST_CLUSTER_WEB_UPDATE')=='1':root=root/'device';root.mkdir(mode=0o700)
        root.chmod(0o700)
        prefix=root/'installed'
        marker='cluster-forward-'+secrets.token_hex(12)
        path=root/'fixture.txt';path.write_text(marker+'\n')
        try:
            if os.environ.get('AIC_TEST_VERSIONED_DEVICE_MATRIX') == '1' and not mixed_old_only:
                assert gateway and control_a is not None and control_b is not None
                from cluster_device_version_matrix import exercise as release_observation
                release_observation(req,peer_req,rpc,owner,foreign,ah,bh,issuer,ca,gateway,control_a,control_b,check,share_email)
            sha=hashlib.sha256(binary.read_bytes()).hexdigest()
            installed=subprocess.run([str(binary),'install','--prefix',str(prefix),'--sha256',sha,'--relay',issuer,'--root',str(root),'--name','cluster-native-fixture','--access-mode','os-user','--confirm-os-user-access','--allow-remote-https'],env=env,capture_output=True,timeout=30)
            assert installed.returncode==0,'native fixture install refused'
            exe=prefix/'agent'
            pair=subprocess.Popen([str(exe),'remote','--pair-os-user','--prefix',str(prefix)],env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0)
            buf=b'';until=time.monotonic()+20
            while time.monotonic()<until:
                readable,_,_=select.select([pair.stdout],[],[],max(0,until-time.monotonic()))
                assert readable and pair.poll() is None,'native fixture pairing ended early'
                buf+=os.read(pair.stdout.fileno(),4096)
                codes=re.findall(rb'^Pairing code: ([A-F0-9]{12})\r?$',buf,re.MULTILINE)
                if codes:break
            assert len(codes)==1
            code=codes[0].decode()
            peer=launch_peer()
            check('native pairing issued on A verifies on separate HTTPS peer',peer_req('/device/verify',obj={'user_code':code},headers=ah)[0]==200)
            check('foreign account cannot approve pair across nodes',peer_req('/device/approve',obj={'user_code':code},headers=bh)[0]==404)
            check('owner approves native pairing on peer',peer_req('/device/approve',obj={'user_code':code},headers=ah)[0]==200)
            pair.communicate(timeout=20);assert pair.returncode==0
            device=json.loads((prefix/'os-user-pair.json').read_text())['device_id'];uuid.UUID(device)
            native_log=(root/"native-agent.log").open("wb") if os.environ.get("AIC_TEST_CLUSTER_LOCAL_COPY")=="1" else None
            signed_update=os.environ.get('AIC_TEST_CLUSTER_WEB_UPDATE')=='1'
            if signed_update:
                assert gateway and control_a and control_b
                subprocess.run([str(exe),'remote','--allow-web-updates','--prefix',str(prefix)],env=env,capture_output=True,check=True,timeout=20)
                gateway.admin_state('b','drain')
            agent=subprocess.Popen([str(exe),'remote','--resume-os-user' if gateway and not signed_update else '--run-os-user','--prefix',str(prefix)],env=env,stdout=native_log or subprocess.DEVNULL,stderr=subprocess.STDOUT if native_log else subprocess.DEVNULL)
            ready(req,device)
            ready(peer_req,device)
            if signed_update:
                gateway.admin_state('b','ready')
                from cluster_web_update_matrix import exercise
                exercise(req,peer_req,gateway_req,ah,bh,device,owner,rpc,completed,control_a,control_b,root,check)
                return
            # The ordinary unversioned native build must not be stamped with
            # the previous signed fixture's real version or Cargo version.
            cli_version=subprocess.check_output([str(binary),'version'],text=True).strip()
            if os.environ.get('GITHUB_ACTIONS')=='true':
                assert cli_version.endswith(' (development build)'), 'CI native fixture must remain intentionally unversioned'
            if cli_version.endswith(' (development build)'):
                for ingress in (req,peer_req):
                    item=next(d for d in ingress('/devices',headers=ah)[1] if d['id']==device)
                    assert 'release_version' not in item
                    item=next(d for d in json.loads(rpc(ingress,owner,'list_devices',{})['content'][0]['text']) if d['id']==device)
                    assert item['app_version'] is None
                check('actual unversioned Agent remains unknown from both cluster ingress nodes',True)
            if gateway and control_a is not None and not mixed_old_only:
                assert replace_node is not None
                # A fresh native session has no cached user results or
                # transfer status leases. Exercise both real replacements
                # without shortening any production TTL. The busy-work
                # proof later exercises the same operator on live handles.
                before=(prefix/'os-user-pair.json').read_bytes()
                pid=agent.pid
                # Persistent HTTPS clients (including Cloudflare Tunnel) are
                # pinned by TCP passthrough. Exercise the real HAProxy, not an
                # urllib request that always sends Connection: close. No retry
                # is permitted for an uncertain/non-idempotent operation.
                persistent_ingress = hasattr(gateway, 'statuses') and 'ingress_connections' in control_a('status')
                rolled_markers=[]
                retained_roll_results=[]
                roll_path=root/'rolling-markers.txt'
                roll_path.write_text('')
                def new_connection():
                    parsed=urllib.parse.urlsplit(issuer)
                    return http.client.HTTPSConnection(parsed.hostname, parsed.port, context=ssl.create_default_context(cafile=str(ca)), timeout=10)
                def send_rpc(conn, token, tool, args, ident):
                    body=json.dumps({'jsonrpc':'2.0','id':ident,'method':'tools/call','params':{'name':tool,'arguments':args}}).encode()
                    conn.request('POST','/mcp',body=body,headers={'Content-Type':'application/json','Authorization':'Bearer '+token,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
                def recv_rpc(conn, ident):
                    response=conn.getresponse();raw=response.read().decode()
                    assert response.status==200, (response.status,raw[:250])
                    if raw.startswith('data: '):
                        out=next(json.loads(x[6:]) for x in raw.splitlines() if x.startswith('data: ') and json.loads(x[6:]).get('id')==ident)
                    else:out=json.loads(raw)
                    assert out['id']==ident and 'result' in out,raw[:500]
                    return out['result']
                def roll(label,source,dest,status_source,status_dest):
                    old=status_source('status');other=status_dest('status')
                    assert old['connections']==1 and other['connections']==0,(old,other)
                    idle=busy=None
                    # Force deterministic source for both persistent TLS sockets,
                    # then restore peer readiness before starting the drain.
                    if persistent_ingress:
                        gateway.admin_state(dest,'drain')
                        try:
                            idle=new_connection();send_rpc(idle,owner,'list_devices',{},710);assert not recv_rpc(idle,710).get('isError',False)
                            assert idle.sock is not None,'fixture did not establish persistent HTTP/1 keep-alive'
                            busy=new_connection();send_rpc(busy,sibling,'list_devices',{},711);assert not recv_rpc(busy,711).get('isError',False)
                            assert busy.sock is not None
                        finally:gateway.admin_state(dest,'ready')
                        # Admit a native write once, with enough real running time
                        # to overlap begin/handoff. This file is fixture-owned.
                        token='planned-'+secrets.token_hex(10)
                        started_gate=root/(token+'.started')
                        command='printf started > '+shlex.quote(str(started_gate))+'; sleep 8; printf "%s\\n" '+shlex.quote(token)+' >> '+shlex.quote(str(roll_path))+' && printf %s '+shlex.quote(token)
                        send_rpc(busy,sibling,'start_process',{'deviceId':device,'command':command,'timeout_ms':15000},712)
                        until=time.monotonic()+6
                        while time.monotonic()<until and (not started_gate.exists() or started_gate.read_text()!='started'):time.sleep(.03)
                        if not started_gate.exists() or started_gate.read_text()!='started':
                            # Capture actual synthetic tool response instead of
                            # concealing policy or transport refusals in a timer.
                            try:
                                busy.sock.settimeout(1)
                                diagnostic=recv_rpc(busy,712)
                            except (OSError,AssertionError,http.client.HTTPException) as error:
                                diagnostic=repr(error)
                            raise AssertionError(('native write did not start before drain',diagnostic,status_source('status'),status_dest('status'),gateway.statuses(),agent.poll()))
                        assert status_source('status')['calls']>0,'in-flight write was not admitted before drain'
                    try:
                        check(f'{label}: begin planned drain',status_source('begin',other['node'])['ok'])
                        gateway.wait(source,'DOWN');gateway.wait(dest,'UP')
                        if persistent_ingress:
                            # Idle old HTTP1 is retired by origin, not because
                            # the fixture killed every TCP socket at the gateway.
                            idle.sock.settimeout(8)
                            assert idle.sock.recv(1)==b'', 'old idle TLS keep-alive remained pinned'
                            check(f'{label}: old idle HTTP keep-alive retired at origin',True)
                        check(f'{label}: permit exact idle handoff',status_source('handoff',other['node'])['ok'])
                        if persistent_ingress:
                            assert status_source('status')['calls']>0,'write did not overlap drain'
                            # Eight seconds of actual native execution exceed
                            # the 500 ms deferred response threshold. No shell
                            # loop or unsupported native policy bypass is used.
                            accepted=recv_rpc(busy,712)
                            cid=accepted.get('structuredContent',{}).get('call_id')
                            assert cid,'accepted long write should retain an exact deferred result'
                            accepted=completed(gateway_req,sibling,accepted)
                            assert not accepted.get('isError',False),accepted
                            # Native start_process returns after its real 3s
                            # wait cap, not after an eight-second program exits.
                            # Preserve that exact original result; continue the
                            # existing same-family process through the survivor.
                            native=accepted.get('structuredContent',{})
                            process_id=native.get('pid')
                            assert process_id and native.get('status')=='running' and native.get('waitCapped') is True,accepted
                            retained_roll_results.append((cid,accepted))
                            until=time.monotonic()+20
                            output=''
                            while time.monotonic()<until:
                                result=completed(gateway_req,sibling,rpc(gateway_req,sibling,'read_process_output',{'deviceId':device,'pid':process_id,'timeout_ms':1000}))
                                if result.get('isError',False) and 'idle handoff checking; nothing ran' in json.dumps(result):
                                    time.sleep(.2);continue
                                assert not result.get('isError',False),result
                                output+=json.dumps(result)
                                if token in output:break
                                time.sleep(.1)
                            assert token in output,('original native process did not finish across rolling ingress',output[-2000:])
                            rolled_markers.append(token)
                            check(f'{label}: accepted write response, existing terminal and native marker survive ingress retirement',roll_path.read_text().splitlines()==rolled_markers)
                        until=time.monotonic()+30
                        while time.monotonic()<until:
                            src=status_source('status');dst=status_dest('status')
                            if src['connections']==0 and dst['connections']==1 and src['pending_handoffs']==0 and src['routable_connections']==0 and dst['routable_connections']==1:break
                            time.sleep(.15)
                        check(f'{label}: same paired Agent reconnects',src['connections']==0 and dst['connections']==1 and src['pending_handoffs']==0 and src['routable_connections']==0 and dst['routable_connections']==1 and agent.pid==pid and agent.poll() is None and (prefix/'os-user-pair.json').read_bytes()==before)
                        if persistent_ingress:
                            # New TLS reaches the survivor, including exact marker
                            # output from the original accepted write. No replay.
                            result=completed(gateway_req,sibling,rpc(gateway_req,sibling,'read_file',{'deviceId':device,'path':str(roll_path)}))
                            assert not result.get('isError',False),('post-handoff read failed', result,src,dst)
                            check(f'{label}: new ingress read sees exact prior marker with no duplicate write',not result.get('isError',False) and all(x in json.dumps(result) for x in rolled_markers) and roll_path.read_text().splitlines()==rolled_markers)
                        until=time.monotonic()+20
                        while time.monotonic()<until:
                            finished=status_source('finish',other['node'])
                            if finished['ok']:break
                            time.sleep(.2)
                        assert finished['ok'] and finished['phase']=='sealed',finished
                        if persistent_ingress:assert finished['ingress_quiescent'] and finished['ingress_connections']==0,finished
                        fresh=replace_node(source,old['node'])
                        check(f'{label}: exact sealed process replaced by ready incarnation',fresh['node']!=old['node'] and fresh['ready'] and status_dest('status')['connections']==1)
                        if persistent_ingress:
                            for cid,expected_result in retained_roll_results:
                                for ingress in (req,peer_req,gateway_req):
                                    original=rpc(ingress,sibling,'get_tool_result',{'call_id':cid})
                                    meta=original['structuredContent']
                                    assert meta['call_id']==cid and meta['status']=='completed' and meta['result']==expected_result,original
                                    for denied_token in (owner,foreign):
                                        denied=rpc(ingress,denied_token,'get_tool_result',{'call_id':cid})
                                        assert denied.get('isError',False) and 'result' not in denied.get('structuredContent',{}),denied
                            check(f'{label}: original deferred result exact ID survives replacement across ingress and remains family isolated',True)
                    finally:
                        if idle:idle.close()
                        if busy:busy.close()
                # Also cancel a real drain before any handoff is admitted.
                a=control_a('status');b=control_b('status')
                check('cancel proof starts drain on connected A',control_a('begin',b['node'])['ok'])
                gateway.wait('a','DOWN')
                back=control_a('cancel',b['node'])
                gateway.wait('a','UP')
                check('cancel restores A without changing native connection',back['ok'] and back['ready'] and back['connections']==1 and agent.pid==pid and agent.poll() is None)
                roll('rolling A to B','a','b',control_a,control_b)
                roll('rolling B to replacement A','b','a',control_b,control_a)
                ready(gateway_req,device)
                check('full A-B-A replacement preserves pairing and same native process',agent.pid==pid and agent.poll() is None and (prefix/'os-user-pair.json').read_bytes()==before and control_a('status')['connections']==1 and control_b('status')['connections']==0)
            if os.environ.get("AIC_TEST_CLUSTER_LOCAL_COPY")=="1":
                from cluster_shared_copy_local import execute as local_copy
                local_copy(req,peer_req,issuer,ca,ah,bh,owner,foreign,share_email,rpc,check,gateway,root,device,env,binary,stop,
                           member_sibling=member_sibling,http_connections=http_connections,new_http_family=new_http_family,renew_tokens=renew_tokens,cloud_memory=cloud_memory,inspect_access=inspect_access)
                return
            if os.environ.get("AIC_TEST_SHARED_CLUSTER")=="1" and not mixed_old_only:
                if renew_tokens: owner,sibling,foreign,member_sibling=renew_tokens()
                from cluster_shared_runtime_matrix import execute as shared_runtime
                def shared_handoff():
                    roll('shared receipt rolling A to B','a','b',control_a,control_b)
                    roll('shared receipt rolling B to A','b','a',control_b,control_a)
                shared_runtime(req,peer_req,rpc,completed,check,ah,bh,foreign,member_sibling,owner,device,prefix,path,marker,env,share_email,
                               handoff=shared_handoff if gateway else None,agent_pid=agent.pid,inspect_access=inspect_access)
                if os.environ.get("AIC_TEST_CLUSTER_SHARED_ONLY")=="1":return
                if renew_tokens: owner,sibling,foreign,member_sibling=renew_tokens()
            # A separate disposable pairing issued by B is polled and
            # approved through A. Original PKCE, tenant and one-time proofs
            # remain mandatory and no device credential is logged.
            verifier=secrets.token_urlsafe(32)
            challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')
            st,p,_=peer_req('/device/start',obj={'name':'cluster-pair-poll-fixture','code_challenge':challenge})
            assert st==200
            user_code=p['user_code'];device_code=p['device_code']
            assert req('/device/verify',obj={'user_code':user_code},headers=ah)[0]==200
            assert req('/device/approve',obj={'user_code':user_code},headers=ah)[0]==200
            check('cluster pair poll rejects wrong PKCE',req('/device/poll',obj={'device_code':device_code,'code_verifier':secrets.token_urlsafe(32)})[0]==403)
            st,p,_=req('/device/poll',obj={'device_code':device_code,'code_verifier':verifier})
            check('cluster device-code poll on different node succeeds',st==200 and bool(p.get('device_token')))
            check('cluster pairing poll replay denied',peer_req('/device/poll',obj={'device_code':device_code,'code_verifier':verifier})[0]==404)
            result=rpc(peer_req,owner,'list_devices',{})
            rows=json.loads(result['content'][0]['text'])
            check('peer lists exact remote device online',any(r['id']==device and r['status']=='online' for r in rows))
            rows=json.loads(rpc(peer_req,foreign,'list_devices',{})['content'][0]['text'])
            check('peer list excludes foreign tenant device',not any(r['id']==device for r in rows))
            # The durable personal group is live across readers. A different
            # tenant cannot see its name or gain access by guessing the ID.
            st,g,_=req('/device-groups/create',obj={'name':'研发分组'},headers=ah);assert st==200
            assert peer_req('/device-groups/assign',obj={'device_id':device,'group_id':g['id']},headers=ah)[0]==200
            rows=json.loads(rpc(peer_req,owner,'list_devices',{'group_name':'研发分组'})['content'][0]['text'])
            check('peer MCP group name filter and metadata',len(rows)==1 and rows[0]['id']==device and rows[0]['group_id']==g['id'] and rows[0]['group_name']=='研发分组' and rows[0]['group_path']==['研发分组'])
            path_rows=json.loads(rpc(peer_req,owner,'list_devices',{'group_path':['研发分组']})['content'][0]['text'])
            check('MCP directory path compatibility filter',len(path_rows)==1 and path_rows[0]['id']==device)
            rows=json.loads(rpc(peer_req,foreign,'list_devices',{'group_id':g['id']})['content'][0]['text'])
            check('foreign account cannot use private group to expose device',not rows)
            assert peer_req('/device-groups/rename',obj={'group_id':g['id'],'name':'研发新分组'},headers=ah)[0]==200
            rows=json.loads(rpc(req,owner,'list_devices',{'group_name':'研发新分组'})['content'][0]['text'])
            check('MCP group rename visible without reconnect',len(rows)==1 and rows[0]['group_name']=='研发新分组')
            st,child,_=peer_req('/device-groups/create',obj={'name':'华南目录','parent_id':g['id']},headers=ah);assert st==200
            assert req('/device-groups/assign',obj={'device_id':device,'group_id':child['id']},headers=ah)[0]==200
            rows=json.loads(rpc(peer_req,owner,'list_devices',{'group_path':['研发新分组']})['content'][0]['text'])
            check('MCP complete path groups by descendants',len(rows)==1 and rows[0]['id']==device and rows[0]['group_path']==['研发新分组','华南目录'])
            rows=json.loads(rpc(peer_req,foreign,'list_devices',{'group_path':['研发新分组']})['content'][0]['text'])
            check('MCP path cannot expand access to foreign device',not rows)
            assert peer_req('/device-groups/move',obj={'group_id':g['id'],'parent_id':child['id']},headers=ah)[0]==409
            assert req('/device-groups/delete',obj={'group_id':g['id']},headers=ah)[0]!=200
            assert peer_req('/device-groups/move',obj={'group_id':child['id'],'parent_id':None},headers=ah)[0]==200
            rows=json.loads(rpc(peer_req,owner,'list_devices',{'group_path':['华南目录']})['content'][0]['text'])
            check('MCP directory relocation retains exact device with new path',len(rows)==1 and rows[0]['id']==device and rows[0]['group_path']==['华南目录'])
            assert peer_req('/device-groups/delete',obj={'group_id':child['id']},headers=ah)[0]==200
            assert req('/device-groups/assign',obj={'device_id':device,'group_id':None},headers=ah)[0]==200
            rows=json.loads(rpc(peer_req,owner,'list_devices',{})['content'][0]['text'])
            check('MCP ungrouped device reports null metadata',any(r['id']==device and r['group_id'] is None and r['group_name'] is None and r['group_path']==[] for r in rows))
            # MCP transfer control reaches the exact owning Cloud node. Binary
            # HTTP still goes to that owner, not through the control broker.
            started=rpc(peer_req,owner,'download_device_file',{'deviceId':device,'path':str(path)})
            assert not started.get('isError',False),started['content'][0]['text']
            dl=json.loads(started['content'][0]['text'])
            deadline=time.monotonic()+20
            while time.monotonic()<deadline:
                info=rpc(peer_req,owner,'file_transfer_status',{'transferId':dl['transfer_id']})
                assert not info.get('isError',False),info['content'][0]['text']
                state=json.loads(info['content'][0]['text'])
                if state['phase']=='ready':break
                time.sleep(.1)
            check('cluster transfer creation and status routed to same coordinator',state['phase']=='ready' and state['sha256']==hashlib.sha256(path.read_bytes()).hexdigest())
            for token in (sibling,foreign):
                check('cluster transfer status denied for foreign family or tenant',
                      rpc(peer_req,token,'file_transfer_status',{'transferId':dl['transfer_id']}).get('isError',False))
            h={'Authorization':dl['authorization_header']}
            st,b,_=peer_req('/file-transfer/download/'+dl['transfer_id'],headers=h,binary_response=True)
            check('cluster download streamed through peer TLS path',st==200 and b==path.read_bytes())
            st,b,hdr=peer_req('/file-transfer/download/'+dl['transfer_id'],headers={**h,'Range':'bytes=1-3'},binary_response=True)
            check('cluster peer download preserves range and bytes',st==206 and b==path.read_bytes()[1:4] and hdr['Content-Range'].startswith('bytes 1-3/'))
            check('cluster peer rejects wrong download capability',
                  peer_req('/file-transfer/download/'+dl['transfer_id'],headers={'Authorization':'AICTransfer invalid'},binary_response=True)[0]==404)
            stopped=rpc(peer_req,owner,'cancel_file_transfer',{'transferId':dl['transfer_id']})
            check('cluster transfer cancel on peer routes to exact coordinator',json.loads(stopped['content'][0]['text'])['phase']=='cancelled')
            payload=b'\x00\xffcluster-transfer-peer\x80'*32768
            target=root/'uploaded-peer.bin'
            started=rpc(peer_req,owner,'prepare_file_upload',{'deviceId':device,'path':str(target)})
            assert not started.get('isError',False),started['content'][0]['text']
            upload=json.loads(started['content'][0]['text'])
            path_upload='/file-transfer/upload/'+upload['transfer_id']
            auth={'Authorization':upload['authorization_header']}
            midpoint=len(payload)//2
            st,b,_=peer_req(path_upload,headers={**auth,'Content-Range':f'bytes 0-{midpoint-1}/{len(payload)}'},binary=payload[:midpoint])
            assert st==202 and b['offset']==midpoint and not b['complete']
            st,b,_=peer_req(path_upload,headers={**auth,'Content-Range':f'bytes {midpoint}-{len(payload)-1}/{len(payload)}'},binary=payload[midpoint:])
            assert st==202 and b['offset']==len(payload) and b['complete']
            deadline=time.monotonic()+20
            while time.monotonic()<deadline:
                info=rpc(peer_req,owner,'file_transfer_status',{'transferId':upload['transfer_id']})
                assert not info.get('isError',False)
                state=json.loads(info['content'][0]['text'])
                if state['phase']=='completed':break
                time.sleep(.1)
            check('cluster upload two ranges streamed through peer with native SHA exact',state['phase']=='completed' and target.read_bytes()==payload and state['sha256']==hashlib.sha256(payload).hexdigest())
            pending=rpc(peer_req,owner,'prepare_file_upload',{'deviceId':device,'path':str(root/'pending-upload.bin')})
            assert not pending.get('isError',False),pending['content'][0]['text']
            upload=json.loads(pending['content'][0]['text'])
            stopped=rpc(peer_req,owner,'cancel_file_transfer',{'transferId':upload['transfer_id']})
            check('cluster prepared upload cancelled on peer without file effects',json.loads(stopped['content'][0]['text'])['phase']=='cancelled' and not (root/'pending-upload.bin').exists())
            if gateway:
                # Force only new connections onto B at the disposable gateway;
                # existing A TCP connections remain alive. The second actual
                # native agent is independently installed and paired.
                second_root=root/'second-native';second_root.mkdir(mode=0o700)
                second_prefix=second_root/'installed'
                second_pair=None;second_agent=None
                try:
                    installed=subprocess.run([str(binary),'install','--prefix',str(second_prefix),'--sha256',sha,'--relay',issuer,'--root',str(second_root),'--name','cluster-native-sink','--access-mode','os-user','--confirm-os-user-access','--allow-remote-https'],env=env,capture_output=True,timeout=30)
                    assert installed.returncode==0,'second native fixture install refused'
                    second_exe=second_prefix/'agent'
                    second_pair=subprocess.Popen([str(second_exe),'remote','--pair-os-user','--prefix',str(second_prefix)],env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0)
                    buf=b'';until=time.monotonic()+20
                    while time.monotonic()<until:
                        readable,_,_=select.select([second_pair.stdout],[],[],max(0,until-time.monotonic()))
                        assert readable and second_pair.poll() is None,'second native pairing ended early'
                        buf+=os.read(second_pair.stdout.fileno(),4096)
                        codes=re.findall(rb'^Pairing code: ([A-F0-9]{12})\r?$',buf,re.MULTILINE)
                        if codes:break
                    assert len(codes)==1
                    code=codes[0].decode()
                    assert peer_req('/device/verify',obj={'user_code':code},headers=ah)[0]==200
                    assert peer_req('/device/approve',obj={'user_code':code},headers=ah)[0]==200
                    second_pair.communicate(timeout=20);assert second_pair.returncode==0
                    other=json.loads((second_prefix/'os-user-pair.json').read_text())['device_id']
                    assert other!=device
                    gateway.admin_state('a','drain')
                    try:
                        second_agent=subprocess.Popen([str(second_exe),'remote','--run-os-user','--prefix',str(second_prefix)],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                        ready(peer_req,other)
                        check('cross-copy native endpoints are on different Cloud nodes',control_a('status')['connections']==1 and control_b('status')['connections']==1)
                    finally:gateway.admin_state('a','ready')
                    data=root/'copy-source.bin'
                    payload=(b'\x00\xffcluster-native-copy\x80'*262144)+b'exact-tail'
                    data.write_bytes(payload)
                    copied=second_root/'copied.bin'
                    returned=root/'returned.bin'
                    def copy_file(requester,src_device,src,dst_device,dst,expected):
                        args={'sourceDeviceId':src_device,'sourcePath':str(src),'destinationDeviceId':dst_device,'destinationPath':str(dst)}
                        result=rpc(requester,owner,'copy_device_file',args)
                        assert not result.get('isError'),result
                        transfer_id=json.loads(result['content'][0]['text'])['transfer_id']
                        check('remote copy status remains exact-family only',rpc(req,sibling,'file_transfer_status',{'transferId':transfer_id}).get('isError',False) and rpc(peer_req,foreign,'file_transfer_status',{'transferId':transfer_id}).get('isError',False))
                        until=time.monotonic()+30
                        while time.monotonic()<until:
                            status=rpc(requester,owner,'file_transfer_status',{'transferId':transfer_id})
                            assert not status.get('isError'),status
                            state=json.loads(status['content'][0]['text'])
                            if state['phase'] in ('completed','failed','commit_uncertain','cancelled'):break
                            time.sleep(.1)
                        assert state['phase']==expected,state
                        return state
                    began=time.monotonic()
                    state=copy_file(peer_req,device,data,other,copied,'completed')
                    check('real cross-owner native copy A to B exact byte and SHA',copied.read_bytes()==payload and data.read_bytes()==payload and state['sha256']==hashlib.sha256(payload).hexdigest() and state['transport']=='relay')
                    state=copy_file(req,other,copied,device,returned,'completed')
                    check('real cross-owner native copy B to A exact byte and SHA',returned.read_bytes()==payload and state['sha256']==hashlib.sha256(payload).hexdigest())
                    print('MEASURE two cross-node native copies seconds',round(time.monotonic()-began,3),flush=True)
                    state=copy_file(peer_req,device,data,other,copied,'failed')
                    check('cross-copy preserves existing destination',copied.read_bytes()==payload and state['failure']=='destination_conflict_or_exists')
                    missing=second_root/'missing-parent'/'file.bin'
                    state=copy_file(req,device,data,other,missing,'failed')
                    check('cross-copy missing parent is explicit and never created',state['failure']=='destination_path_not_found' and not missing.parent.exists())
                    check('internal copy control has no public MCP admission',rpc(req,owner,'_cluster_copy_sink_open',{}).get('isError',False))
                    if os.environ.get("AIC_TEST_SHARED_CLUSTER")=="1":
                        if renew_tokens:owner,sibling,foreign,member_sibling=renew_tokens()
                        from cluster_shared_copy_matrix import execute as shared_copy
                        shared_copy(req,peer_req,issuer,ca,ah,bh,owner,foreign,share_email,rpc,check,control_a,control_b,gateway,root,device,root,other,second_root,stop,
                                    member_sibling=member_sibling,http_connections=http_connections,new_http_family=new_http_family,renew_tokens=renew_tokens,old_cloud_peer=old_cloud_peer,cloud_memory=cloud_memory,inspect_access=inspect_access)
                        if renew_tokens:owner,sibling,foreign,member_sibling=renew_tokens()
                finally:
                    for p in (second_agent,second_pair):
                        if p is not None and p.poll() is None:stop(p)
                    until=time.monotonic()+15
                    while time.monotonic()<until and control_b('status')['connections']!=0:time.sleep(.1)
                check('second synthetic native stops without disturbing A',control_a('status')['connections']==1 and control_b('status')['connections']==0)
            if mixed_old_only:return
            if os.environ.get('AIC_TEST_FORWARD_FAULTS')=='1':
                from cluster_forward_fault_matrix import exercise as forward_faults
                agent=forward_faults(req,peer_req,rpc,completed,owner,sibling,foreign,device,root,prefix,agent,env,gateway,control_a,control_b,check,pathlib.Path(ca).parent/'forward-faults')
            # Native agent is connected only to node A. All requests below
            # enter node B via the exact TLS host with a different backend socket.
            result=rpc(peer_req,owner,'read_file',{'deviceId':'cluster-native-fixture','path':str(path)})
            assert not result.get('isError',False),result['content'][0]['text']
            deadline=time.monotonic()+20
            while result.get('structuredContent',{}).get('status') in ('pending','executing') and time.monotonic()<deadline:
                result=rpc(peer_req,owner,'get_tool_result',{'call_id':result['structuredContent']['call_id']})
                time.sleep(.05)
            check('peer routes actual native file read by name',marker in result['content'][0]['text'])
            result=rpc(peer_req,owner,'start_process',{'deviceId':device,'command':'sleep 1; printf %s '+marker,'timeout_ms':2000})
            assert not result.get('isError',False),result['content'][0]['text']
            cid=result.get('structuredContent',{}).get('call_id')
            assert cid,'slow native routed result did not return a stable deferred id'
            deadline=time.monotonic()+20
            while time.monotonic()<deadline:
                result=rpc(peer_req,owner,'get_tool_result',{'call_id':cid})
                if result.get('structuredContent',{}).get('status')=='completed':break
                assert not result.get('isError',False),result['content'][0]['text']
                time.sleep(.1)
            check('actual peer deferred native process returns complete output',result['structuredContent']['status']=='completed' and marker in result['content'][0]['text'])
            direct=rpc(req,owner,'get_tool_result',{'call_id':cid})
            check('original node returns same exact result',marker in direct['content'][0]['text'])
            for token in (sibling,foreign):
                denied=rpc(peer_req,token,'get_tool_result',{'call_id':cid})
                check('foreign family or tenant cannot retrieve remote result',denied.get('isError',False) and marker not in json.dumps(denied))
            denied=rpc(peer_req,foreign,'read_file',{'deviceId':device,'path':str(path)})
            check('foreign tenant cannot dispatch remote device',denied.get('isError',False) and marker not in json.dumps(denied))
            # Revoke through the non-owning HTTPS peer; the origin node must
            # no longer authorize the original family from its live shared DB.
            if os.environ.get('AIC_TEST_FORWARD_FAULTS')=='1':
                from cluster_forward_fault_matrix import revoke_inflight
                revoke_inflight(req,peer_req,rpc,owner,client,device,root,check,pathlib.Path(ca).parent/'forward-faults')
            else:
                assert peer_req('/revoke',form={'token':owner,'client_id':client})[0]==200
            st,_,_=req('/mcp',obj={'jsonrpc':'2.0','id':981,'method':'tools/call','params':{'name':'get_tool_result','arguments':{'call_id':cid}}},headers={'Authorization':'Bearer '+owner,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
            check('exact revoke from peer denies original token on owner node',st==401)
            check('sibling family remains usable',not rpc(peer_req,sibling,'list_devices',{}).get('isError',False))
            # A drain is coordinated through an owner-only Unix socket, not
            # by a public MCP or browser request. Existing work must complete.
            a=control_a('status');b=control_b('status')
            agent_pid=agent.pid;pair_before=(prefix/'os-user-pair.json').read_bytes()
            if gateway:
                background=rpc(peer_req,sibling,'start_process',{'deviceId':device,'command':'cat','timeout_ms':100})
                background=completed(peer_req,sibling,background)
                background_pid=background.get('structuredContent',{}).get('pid');assert background_pid,background
                check('original gateway keeps native agent on A',control_a('status')['connections']==1 and control_b('status')['connections']==0)
            result=rpc(peer_req,sibling,'start_process',{'deviceId':device,'command':'sleep 1.7; printf %s '+marker,'timeout_ms':2000})
            cid=result.get('structuredContent',{}).get('call_id');assert cid
            check('native command is still pending before drain',result.get('structuredContent',{}).get('status') in ('pending','executing'))
            check('local operator starts drain with ready peer',control_a('begin',b['node'])['ok'])
            check('gateway removes draining backend without stopping connection',req('/health/ready')[0]==503 and peer_req('/health/ready')[0]==200 and control_a('status')['connections']>=1)
            check('cannot drain last ready peer',not control_b('begin',a['node'])['ok'])
            check('finish refuses while native connection exists',not control_a('finish',b['node'])['ok'] and agent.poll() is None)
            st,busy,_=req('/device/update',obj={'device_id':device,'offer_id':str(uuid.uuid4()),'background':True},headers=ah)
            check('draining node refuses new browser update admission',st==409 and 'update_busy' in json.dumps(busy))
            deadline=time.monotonic()+20
            while time.monotonic()<deadline:
                result=rpc(peer_req,sibling,'get_tool_result',{'call_id':cid})
                if result.get('structuredContent',{}).get('status')=='completed':break
                time.sleep(.1)
            assert result.get('structuredContent',{}).get('status')=='completed' and marker in result['content'][0]['text'],json.dumps(result)[:1800]
            check('previous admitted native command completes during drain',True)
            check('draining node does not admit unrelated new native call',rpc(peer_req,sibling,'read_file',{'deviceId':device,'path':str(path)}).get('isError',False))
            if gateway:
                gateway.wait('a','DOWN');gateway.wait('b','UP')
                check('HAProxy removes A while existing TLS socket remains',control_a('status')['connections']==1 and control_a('status')['pending_handoffs']==1)
                check('operator permits idle handoff after gateway drain',control_a('handoff',b['node'])['ok'])
                until=time.monotonic()+20
                while time.monotonic()<until:
                    current=control_a('status')
                    if current['handoff_busy']>0 and current['handoff_pending']==0:break
                    time.sleep(.1)
                assert current['handoff_busy']>0 and current['connections']==1 and agent.pid==agent_pid and agent.poll() is None,{'operator':current,'agent_exit':agent.poll()}
                check('actual native busy proof retains running terminal',True)
                continued=rpc(gateway_req,sibling,'interact_with_process',{'deviceId':device,'pid':background_pid,'input':marker+'\n','timeout_ms':1000})
                # A concurrent idle probe may explicitly decline an admission
                # before any action. Only retry that exact no-effect refusal.
                if continued.get('isError') and 'idle handoff checking; nothing ran' in json.dumps(continued):
                    time.sleep(.5);continued=rpc(gateway_req,sibling,'interact_with_process',{'deviceId':device,'pid':background_pid,'input':marker+'\n','timeout_ms':1000})
                continued=completed(gateway_req,sibling,continued)
                assert not continued.get('isError',False),continued
                if marker not in json.dumps(continued):
                    continued=completed(gateway_req,sibling,rpc(gateway_req,sibling,'read_process_output',{'deviceId':device,'pid':background_pid,'timeout_ms':500}))
                check('existing same-family terminal interaction works during drain',not continued.get('isError',False) and marker in json.dumps(continued))
                terminated=rpc(gateway_req,sibling,'force_terminate',{'deviceId':device,'pid':background_pid})
                if terminated.get('isError') and 'idle handoff checking; nothing ran' in json.dumps(terminated):
                    time.sleep(.5);terminated=rpc(gateway_req,sibling,'force_terminate',{'deviceId':device,'pid':background_pid})
                terminated=completed(gateway_req,sibling,terminated)
                check('existing terminal can finish without restarting native agent',not terminated.get('isError',False))
                started=time.monotonic();deadline=started+25
                while time.monotonic()<deadline:
                    aa=control_a('status');bb=control_b('status')
                    if aa['connections']==0 and bb['connections']==1 and aa['pending_handoffs']==0 and aa['routable_connections']==0 and bb['routable_connections']==1:break
                    time.sleep(.15)
                check('actual Agent hands off A to B with same process and pairing',aa['connections']==0 and bb['connections']==1 and aa['pending_handoffs']==0 and aa['routable_connections']==0 and bb['routable_connections']==1 and agent.pid==agent_pid and agent.poll() is None and (prefix/'os-user-pair.json').read_bytes()==pair_before)
                print('MEASURE planned idle handoff seconds',round(time.monotonic()-started,3),flush=True)
                read=rpc(gateway_req,sibling,'read_file',{'deviceId':device,'path':str(path)})
                until=time.monotonic()+10
                while read.get('structuredContent',{}).get('status') in ('pending','executing') and time.monotonic()<until:
                    read=rpc(gateway_req,sibling,'get_tool_result',{'call_id':read['structuredContent']['call_id']})
                check('new gateway request reaches B after actual handoff',not read.get('isError',False) and marker in read['content'][0]['text'])
                state=control_a('status')
                finished=control_a('finish',b['node'])
                if not persistent_ingress or state.get('retained_transfer_statuses') is None or state['retained_transfer_statuses']>0:
                    check('old node retains non-migratable payload leases rather than forcing shutdown',not finished['ok'])
                else:
                    # A migrated result is not a reason to force the old node;
                    # either explicit quiescent sealing succeeds or real retained
                    # work remains visible and must finish naturally.
                    if finished['ok']:
                        check('eligible result handoff permits exact quiescent finish',finished['phase']=='sealed' and finished['ingress_quiescent'] and finished['connections']==0)
                    else:
                        check('unfinished sealed ingress or retained work remains an explicit stop blocker',not finished['ingress_quiescent'] or (finished['retained_results'] or 0)>0 or (finished['retained_transfer_statuses'] or 0)>0 or finished['retained_families']>0)
        finally:
            for process in (agent,pair,peer):
                if process is not None and process.poll() is None:stop(process)
