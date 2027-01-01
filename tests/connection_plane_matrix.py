"""Real HTTPS path split, PostgreSQL/NATS, exact native Agent fixture.
All IDs, commands and files are disposable. Production hosts are forbidden.
"""
import hashlib,http.client,json,os,pathlib,re,secrets,select,shlex,ssl,subprocess,tempfile,time,urllib.parse,uuid

def exercise(request,business_a,business_b,connection_req,issuer,ca,cookie,csrf,owner,sibling,
             control_a,control_b,connection_status,gateway,replace,check,pending_login):
    assert os.geteuid()!=0 and issuer.startswith('https://localhost:')
    binary=pathlib.Path(os.environ['AIC_FILE_TRANSFER_AGENT']).resolve()
    pg=os.environ['AIC_TEST_PG_CONTAINER']
    assert re.fullmatch('[a-f0-9]{64}',pg)
    database=urllib.parse.urlsplit(os.environ['AIC_TEST_CLUSTER_PG_URL']).path.lstrip('/')
    assert database in ('aic_cluster_plane','aic_cluster_plane_single')
    env={k:v for k,v in os.environ.items() if not k.startswith('AIC_')}|{'AIC_TLS_CA':str(ca)}
    headers={'Cookie':cookie,'Origin':issuer,'X-AIC-CSRF':csrf}
    def rpc(token,name,args):
        status,body,_=request('/mcp',obj={'jsonrpc':'2.0','id':73,'method':'tools/call','params':{'name':name,'arguments':args}},headers={'Authorization':'Bearer '+token,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
        if status==200 and 'raw' in body:
            body=next(json.loads(x[6:]) for x in body['raw'].splitlines() if x.startswith('data: ') and json.loads(x[6:]).get('id')==73)
        assert status==200 and 'result' in body,(status,body)
        result=body['result'];assert not result.get('isError'),result
        return result
    def complete(token,result):
        deadline=time.monotonic()+25
        while result.get('structuredContent',{}).get('status') in ('pending','executing') and time.monotonic()<deadline:
            result=rpc(token,'get_tool_result',{'call_id':result['structuredContent']['call_id']})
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
    def exact_route(device):
        uuid.UUID(device)
        query=f"SELECT node_id,generation,fence FROM aic_cluster.device_routes WHERE device_id='{device}' AND ready AND expires_at>clock_timestamp()"
        result=subprocess.check_output(['docker','exec',pg,'psql','-XAt','-U','aic_ci','-d',database,'-c',query],text=True,timeout=5).strip()
        parts=result.split('|')
        assert len(parts)==3 and uuid.UUID(parts[0]) and uuid.UUID(parts[1]) and int(parts[2])>0,result
        return result
    check('split gateway denies internal endpoints',request('/internal/retained-result/00000000-0000-0000-0000-000000000000/1',obj={})[0]==403)
    check('business listener rejects agent route before handshake',business_a('/agent')[0]==404 and business_b('/agent')[0]==404)
    check('connection listener refuses business API and public install',all(connection_req(path)[0]==404 for path in ('/','/devices','/install/linux.sh','/.well-known/oauth-authorization-server')))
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
            return all(x['service_role']=='connection' and x['connections']==1 and x['ready'] for x in rows) and len(rows)==len(paired) and all(exact_route(device)==route and proc.poll() is None and (prefix/'os-user-pair.json').read_bytes()==before for device,prefix,before,proc,route in paired)
        try:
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

            path=root/'file.bin';payload=os.urandom(512*1024);path.write_bytes(payload)
            preflight=root/'preflight.txt';preflight.write_text('split-plane preflight')
            read=complete(owner,rpc(owner,'read_file',{'deviceId':device,'path':str(preflight)}))
            assert 'split-plane preflight' in json.dumps(read)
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
                result=complete(sibling,reply['result'])
                proc_id=result.get('structuredContent',{}).get('pid');assert proc_id,result
                return proc_id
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
            proc_id=accepted_process(conn,94)
            if second_conn:second_pid=accepted_process(second_conn,95)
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
            gateway.admin_state('b','ready')
        finally:
            for conn in call_connections:conn.close()
            for p in reversed(processes):
                if p is not None and p.poll() is None:
                    p.terminate();p.wait(timeout=10)
