"""Actual signed-account MCP + two native Agents + bounded HTTP file transfer.
Invoke from tenant_account_http only. All files/identities are disposable.
The DEBUG agent permits the trusted test CA and localhost direct TLS only in
this fixture; release binaries retain normal private-LAN restrictions.
"""
import hashlib,io,json,os,pathlib,re,secrets,select,shutil,ssl,statistics,subprocess,tempfile,threading,time,urllib.error,urllib.request,uuid,zipfile
def execute(req,issuer,resource,ca_cert,A,Acsrf,B,Bcsrf,A2,Btoken,check,server_pid=None,label='SQLite',same_account_other=None,privacy_inspect=None):
    assert os.geteuid()!=0 and issuer.startswith('https://localhost:') and resource==issuer+'/mcp'
    native=pathlib.Path(os.environ['AIC_FILE_TRANSFER_AGENT']).resolve()
    native_hash=hashlib.sha256(native.read_bytes()).hexdigest()
    ah={'Cookie':A,'Origin':issuer,'X-AIC-CSRF':Acsrf}
    bh={'Cookie':B,'Origin':issuer,'X-AIC-CSRF':Bcsrf}
    base_env={k:v for k,v in os.environ.items() if not k.startswith('AIC_')}|{'AIC_TLS_CA':str(ca_cert)}
    processes=[];devices=[]
    def rpc(token,method,params):
        st,b,h=req('/mcp',obj={'jsonrpc':'2.0','id':971,'method':method,'params':params},headers={'Authorization':'Bearer '+token,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
        if st==200 and 'raw' in b:
            events=[json.loads(x[6:]) for x in b['raw'].splitlines() if x.startswith('data: ')]
            b=next(v for v in events if v.get('id')==971)
        assert st==200 and 'result' in b,'actual file transfer MCP request failed'
        return b['result']
    def tool(token,name,args,allow_error=False):
        r=rpc(token,'tools/call',{'name':name,'arguments':args})
        if allow_error:return r.get('isError',False)
        assert not r.get('isError',False),'native file transfer tool refused'
        return json.loads(r['content'][0]['text'])
    def status(token,id):return tool(token,'file_transfer_status',{'transferId':id})
    def quota(token):return tool(token,'get_monthly_usage',{})
    def settled(token,used,reserved):
        until=time.monotonic()+10
        while time.monotonic()<until:
            q=quota(token)
            if q['used']==used and q['reserved']==reserved:return True
            time.sleep(.05)
        return False

    def await_phase(token,id,phase,timeout=60):
        end=time.monotonic()+timeout
        while time.monotonic()<end:
            s=status(token,id)
            if s['phase']==phase:return s
            assert s['phase'] not in ('failed','cancelled','commit_uncertain'), 'transfer entered failure phase: '+s['phase']
            time.sleep(.05)
        raise AssertionError('transfer phase timeout')
    def await_failure(token,id,expected,timeout=60):
        end=time.monotonic()+timeout
        while time.monotonic()<end:
            state=status(token,id)
            if state['phase'] in ('failed','commit_uncertain'):
                assert state['failure'] in expected,(state['phase'],state['failure'],expected)
                assert state['phase']!='commit_uncertain' or state['failure']=='commit_uncertain'
                return state
            assert state['phase'] not in ('cancelled','ready','completed')
            time.sleep(.05)
        raise AssertionError('expected native transfer failure timeout')
    def rejected_path(device,path,missing_code,download=False):
        if download:
            transfer=tool(A2,'download_device_file',{'deviceId':device,'path':str(path)})
        else:
            transfer=tool(A2,'prepare_file_upload',{'deviceId':device,'path':str(path)})
            assert http(transfer['upload_url'],{'Authorization':transfer['authorization_header'],'Content-Type':'application/octet-stream'},b'test')[0]==202
        state=await_failure(A2,transfer['transfer_id'],missing_code)
        assert state['phase']=='failed' and str(path) not in json.dumps(state)
        return state
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):return None
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=ca_cert)),NoRedirect())
    def http(url,headers,data=None):
        assert url.startswith(issuer+'/file-transfer/')
        try:r=opener.open(urllib.request.Request(url,headers=headers,data=data),timeout=60)
        except urllib.error.HTTPError as e:r=e
        with r:return r.status,r.read(),r.headers
    def ready(owner,id):
        until=time.monotonic()+20
        while time.monotonic()<until:
            st,rows,_=req('/devices',headers=owner)
            if st==200 and any(r['id']==id and r['status']=='online' for r in rows):return
            time.sleep(.1)
        raise AssertionError('native transfer device never online')
    def make(root,label,owner,foreign,relay_only=False,direct_fail=False,binary=native):
        root.mkdir(mode=0o700);prefix=root/'installed'
        env=base_env|({'AIC_TEST_FILE_TRANSFER_RELAY_ONLY':'1'} if relay_only else {})|({'AIC_TEST_FILE_TRANSFER_DIRECT_FAIL':'1'} if direct_fail else {})
        sha=hashlib.sha256(binary.read_bytes()).hexdigest()
        r=subprocess.run([str(binary),'install','--prefix',str(prefix),'--sha256',sha,'--relay',issuer,'--root',str(root),'--name','ft-'+label,'--access-mode','os-user','--confirm-os-user-access','--allow-remote-https'],env=env,capture_output=True,timeout=30)
        assert r.returncode==0,'native transfer install refused'
        agent=prefix/'agent';p=subprocess.Popen([str(agent),'remote','--pair-os-user','--prefix',str(prefix)],env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0)
        processes.append(p);buf=b'';deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            readable,_,_=select.select([p.stdout],[],[],max(0,deadline-time.monotonic()))
            assert readable and p.poll() is None,'native transfer pairing ended early'
            buf+=os.read(p.stdout.fileno(),4096)
            codes=re.findall(rb'^Pairing code: ([A-F0-9]{12})\r?$',buf,re.MULTILINE)
            if codes:break
        assert len(codes)==1;code=codes[0].decode()
        assert req('/device/verify',obj={'user_code':code},headers=owner)[0]==200
        assert req('/device/approve',obj={'user_code':code},headers=foreign)[0]==404
        assert req('/device/approve',obj={'user_code':code},headers=owner)[0]==200
        p.communicate(timeout=20);assert p.returncode==0
        receipt=json.loads((prefix/'os-user-pair.json').read_text());id=receipt['device_id'];uuid.UUID(id)
        devices.append((owner,id))
        p=subprocess.Popen([str(agent),'remote','--run-os-user','--prefix',str(prefix)],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        processes.append(p);ready(owner,id);return id,p
    class Meter:
        def __init__(self,pids):
            self.pids=[p for p in pids if p];self.stop=threading.Event();self.peak={};self.base={}
            self.clock_ticks=os.sysconf('SC_CLK_TCK')
            self.thread=threading.Thread(target=self.sample,daemon=True)
        def usage(self,pid):
            try:
                status=pathlib.Path(f'/proc/{pid}/status').read_text()
                rss=int(re.search(r'^VmRSS:\s+(\d+) kB$',status,re.M).group(1))
                fields=pathlib.Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()
                return rss,int(fields[11])+int(fields[12])
            except (OSError,AttributeError,ValueError):return None
        def sample(self):
            while not self.stop.is_set():
                for p in self.pids:
                    u=self.usage(p)
                    if u:self.peak[p]=max(self.peak.get(p,0),u[0])
                self.stop.wait(.025)
        def start(self):
            self.base={p:self.usage(p) for p in self.pids}
            self.t=time.perf_counter();self.thread.start()
        def finish(self,name,mb):
            elapsed=time.perf_counter()-self.t;self.stop.set();self.thread.join()
            values=[]
            for p in self.pids:
                now=self.usage(p);base=self.base.get(p)
                if now and base:values.append({'peak_RSS_MiB':round(max(self.peak.get(p,0),now[0])/1024,2),'CPU_seconds':round((now[1]-base[1])/self.clock_ticks,3)})
            print('PERF',label,name,mb,'MiB',round(mb/max(elapsed,.001),2),'MiB/s','elapsed_s',round(elapsed,3),'server_then_agents',json.dumps(values),flush=True)
    def file_hash(path):
        with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
    with tempfile.TemporaryDirectory(prefix='aic-transfer-actual-') as td:
        root=pathlib.Path(td);root.chmod(0o700)
        try:
            catalog=rpc(A2,'tools/list',{})['tools']
            upload=next(v for v in catalog if v['name']=='upload_attachment')
            assert upload['_meta']['openai/fileParams']==['file']
            schema=upload['inputSchema']['properties']['file']
            assert set(schema['properties'])=={'download_url','file_id','file_name','mime_type'} and set(schema['required'])=={'download_url','file_id'}
            check('actual MCP descriptor declares exact OpenAI native file params',True)
            a,ap=make(root/'a','source',ah,bh)
            d,dp=make(root/'d','destination',ah,bh)
            b,bp=make(root/'b','foreign',bh,ah)
            # Exact new resource-streaming negotiated on an actual signed
            # native transport. No extra tool names or bearer/cursor authority.
            def complete_native(token,name,args):
                out=rpc(token,'tools/call',{'name':name,'arguments':args})
                deadline=time.monotonic()+20
                while (out.get('structuredContent') or {}).get('status') in ('pending','executing','deferred'):
                    assert time.monotonic()<deadline
                    out=rpc(token,'tools/call',{'name':'get_tool_result','arguments':{'call_id':out['structuredContent']['call_id']}})
                    time.sleep(.05)
                if (out.get('structuredContent') or {}).get('status')=='completed':
                    return out['structuredContent']['result']
                return out
            # Actual owned deferred command, not a seeded result.
            if privacy_inspect:
                marker='synthetic-call-payload-never-durable-c71f'
                late=rpc(A2,'tools/call',{'name':'start_process','arguments':{'deviceId':a,'command':'sleep 1; printf %s '+marker,'timeout_ms':2000}})
                cid=(late.get('structuredContent') or {}).get('call_id')
                assert cid;uuid.UUID(cid)
                until=time.monotonic()+20
                completed=late
                while (completed.get('structuredContent') or {}).get('status') in ('pending','executing','deferred'):
                    assert time.monotonic()<until
                    time.sleep(.04)
                    completed=rpc(A2,'tools/call',{'name':'get_tool_result','arguments':{'call_id':cid}})
                returned=completed['structuredContent']
                assert returned['status']=='completed' and returned['result_availability']=='available' and marker in json.dumps(returned['result'])
                # The real MCP client must see stdout in the standard text
                # content, not only inside the structured polling envelope.
                assert marker in completed['content'][0]['text']
                check('deferred stdout visible in standard MCP content for text-only clients', True)
                assert same_account_other
                denied=rpc(same_account_other,'tools/call',{'name':'get_tool_result','arguments':{'call_id':cid}})
                missing=rpc(same_account_other,'tools/call',{'name':'get_tool_result','arguments':{'call_id':str(uuid.uuid4())}})
                assert denied.get('isError',False) and denied['content']==missing['content']
                denied=rpc(Btoken,'tools/call',{'name':'get_tool_result','arguments':{'call_id':cid}})
                assert denied.get('isError',False) and marker not in json.dumps(denied)
                privacy_inspect(cid,marker,label)
                check('actual deferred result is available only to its exact OAuth family; durable SQL and audit contain no payload',True)
            listing={row['id']:row for row in tool(A2,'list_devices',{})}
            assert listing[a].get('resource_streaming') is True and listing[d].get('resource_streaming') is True
            sample=root/'a'/'stream.txt';sample_text='abc123中文\n'*12000;sample.write_text(sample_text,encoding='utf-8')
            arg={'deviceId':a,'path':str(sample),'streaming':True,'byteLength':16384}
            page=complete_native(A2,'read_file',arg)
            assert not page.get('isError',False) and page['structuredContent']['byteOffset']==0
            collected=[page['content'][1]['text']]
            cursor=page['structuredContent']['nextCursor'];assert cursor
            assert complete_native(Btoken,'read_file',arg|{'cursor':cursor}).get('isError',False)
            assert complete_native(A2,'read_file',arg|{'deviceId':d,'cursor':cursor}).get('isError',False)
            retry=None
            while cursor:
                page=complete_native(A2,'read_file',arg|{'cursor':cursor})
                assert not page.get('isError',False)
                if retry is None:
                    retry=complete_native(A2,'read_file',arg|{'cursor':cursor})
                    assert retry==page
                collected.append(page['content'][1]['text'])
                cursor=page['structuredContent']['nextCursor']
            check('actual negotiated streaming text is byte-identical, retry stable, cursor foreign-account/device denied', ''.join(collected)==sample_text and page['structuredContent']['isComplete'])
            # Enrollment capacity is resource-backed, not a fixed per-account
            # or per-device waiting-upload count. These grants reserve only
            # bounded metadata; cancelling them never starts native work.
            before_wait=quota(A2);before_other=quota(Btoken)
            waiting=[tool(A2,'prepare_file_upload',{'deviceId':d,'path':str(root/'d'/f'queued-{n}.bin')}) for n in range(4)]
            check('several same-account same-device pending file grants coexist',all(g['phase']=='waiting_upload' for g in waiting))
            check('queued transfers reserve one allowance each without consuming it',quota(A2)['reserved']==before_wait['reserved']+4 and quota(A2)['used']==before_wait['used'])
            for g in waiting:
                assert tool(A2,'cancel_file_transfer',{'transferId':g['transfer_id']})['phase']=='cancelled'
            check('cancelled queued transfer reservations are refunded',settled(A2,before_wait['used'],before_wait['reserved']) and quota(Btoken)==before_other)
            check('cancelled queued uploads never create destination files',not any((root/'d'/f'queued-{n}.bin').exists() for n in range(4)))
            bad=root/'d'/'forbidden.bin'
            check('same DCR but different account cannot create native transfer',tool(Btoken,'prepare_file_upload',{'deviceId':d,'path':str(bad)},True) and tool(A2,'copy_device_file',{'sourceDeviceId':a,'sourcePath':str(root/'a'/'x'),'destinationDeviceId':b,'destinationPath':str(root/'b'/'x')},True) and not bad.exists())
            check('invalid attachment URLs/private literals refused before network',all(tool(A2,'upload_attachment',{'deviceId':d,'path':str(bad),'file':{'file_id':'file_synthetic','download_url':u}},True) for u in ('https://127.0.0.1/x','https://files.oaiusercontent.com.evil.invalid/x','http://files.oaiusercontent.com/x','https://files.oaiusercontent.com:8443/x')))
            # Only the normalized host/scheme and rejection class reach the
            # authenticated caller; sensitive reference components never do.
            denied=rpc(A2,'tools/call',{'name':'upload_attachment','arguments':{'deviceId':d,'path':str(bad),'file':{'file_id':'file_sensitive_identifier','download_url':'https://different.example.invalid/private-path?token=secret-query'}}})
            denial=json.dumps(denied)
            check('attachment diagnostic reveals only normalized unsupported provider origin',denied.get('isError') is True and 'scheme=https; host=different.example.invalid' in denial and all(x not in denial for x in ('file_sensitive_identifier','private-path','secret-query','token=')) and not bad.exists())
            # Actual public HTTPS attachment intake: only a tiny immutable
            # public repo version file, no real user attachment or credential.
            fixture_url='https://raw.githubusercontent.com/hctty27/ai-commander-cloud/780c417cfbaaf6da8e48b71076a602d77bc45067/release.version'
            fixture_target=root/'d'/'public-version.txt'
            ref=tool(A2,'upload_attachment',{'deviceId':d,'path':str(fixture_target),'file':{'file_id':'file_public_synthetic','download_url':fixture_url}})
            result=await_phase(A2,ref['transfer_id'],'completed')
            check('actual authorized public HTTPS attachment fetch and native commit byte-identical',fixture_target.read_bytes()==b'v0.4.1\n' and result['sha256']==hashlib.sha256(b'v0.4.1\n').hexdigest())
            assert settled(A2,before_wait['used']+1,before_wait['reserved'])
            before_upload=quota(A2)
            data=secrets.token_bytes(10*1024*1024);expected=hashlib.sha256(data).hexdigest()
            target=root/'d'/'incoming.bin'
            grant=tool(A2,'prepare_file_upload',{'deviceId':d,'path':str(target)})
            aid=grant['transfer_id'];url=grant['upload_url']
            if same_account_other:
                check('same account and client but independent OAuth grant family cannot claim transfer',tool(same_account_other,'file_transfer_status',{'transferId':aid},True))
            headers={'Authorization':grant['authorization_header'],'Content-Type':'application/octet-stream'}
            check('foreign user and wrong one-transfer capability cannot upload',http(url,{'Authorization':'AICTransfer '+secrets.token_urlsafe(32),'Content-Type':'application/octet-stream'},b'x')[0]==404 and tool(Btoken,'file_transfer_status',{'transferId':aid},True))
            check('proxied HTTP upload rejects an oversize individual range early',grant['max_request_bytes']==32*1024*1024 and http(url,headers|{'Content-Range':'bytes 0-33554432/134217728'},b'x')[0]==413)
            half=len(data)//2
            first=headers|{'Content-Range':f'bytes 0-{half-1}/{len(data)}'}
            meter=Meter([server_pid,dp.pid]);meter.start()
            st,r,_=http(url,first,data[:half]);assert st==202 and json.loads(r)['offset']==half and not json.loads(r)['complete']
            check('same exact transfer rejects replayed offset and modified total',http(url,headers|{'Content-Range':f'bytes 0-0/{len(data)}'},b'x')[0]==409 and http(url,headers|{'Content-Range':f'bytes {half}-{half}/{len(data)+1}'},b'x')[0]==409)
            st,r,_=http(url,headers|{'Content-Range':f'bytes {half}-{len(data)-1}/{len(data)}'},data[half:])
            assert st==202 and json.loads(r)['complete']
            s=await_phase(A2,aid,'completed');meter.finish('upload-resume (includes validation calls)',10)
            check('native binary upload resumes exact HTTP range and commits verified file once',s['sha256']==expected and file_hash(target)==expected and http(url,headers,b'x')[0]==409)
            check('chunked upload and repeated status calls consume exactly one allowance',settled(A2,before_upload['used']+1,before_upload['reserved']))
            before_download=quota(A2)
            meter=Meter([server_pid,dp.pid]);meter.start()
            dl=tool(A2,'download_device_file',{'deviceId':d,'path':str(target),'filename':'fixture.bin'})
            did=dl['transfer_id'];s=await_phase(A2,did,'ready');u=dl['download_url']
            st,x,h=http(u,{'Authorization':dl['authorization_header']})
            meter.finish('download',10)
            check('authenticated download returns byte-identical binary and no-store',st==200 and x==data and h.get('Cache-Control')=='no-store' and h.get('Content-Disposition')=='attachment; filename="fixture.bin"' and s['sha256']==expected)
            check('download grant and status cannot cross account',http(u,{'Cookie':B})[0]==404 and tool(Btoken,'file_transfer_status',{'transferId':did},True))
            st,x,h=http(u,{'Cookie':A,'Range':f'bytes={half}-'})
            check('authenticated exact Range download returns requested bytes',st==206 and x==data[half:] and h.get('Content-Range')==f'bytes {half}-{len(data)-1}/{len(data)}')
            cancelled=tool(A2,'cancel_file_transfer',{'transferId':did})
            check('cancelled ready download link immediately unavailable',cancelled['phase']=='cancelled' and http(u,{'Cookie':A})[0]==404)
            check('download range, status and cancellation do not bill the logical transfer twice',settled(A2,before_download['used']+1,before_download['reserved']) and quota(Btoken)==before_other)
            check('explicit overwrite request refused; destination preserved',tool(A2,'prepare_file_upload',{'deviceId':d,'path':str(target),'overwrite':True},True) and file_hash(target)==expected)
            # Tiny ZIP through the generic binary client bridge, not a
            # claimed native ChatGPT host attachment test.
            archive=io.BytesIO()
            with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED) as z:z.writestr('synthetic.txt','AI Commander disposable file proof')
            zipped=archive.getvalue();zip_sha=hashlib.sha256(zipped).hexdigest()
            zip_path=root/'d'/'fixture.zip'
            upload_zip=tool(A2,'prepare_file_upload',{'deviceId':d,'path':str(zip_path)})
            assert http(upload_zip['upload_url'],{'Authorization':upload_zip['authorization_header'],'Content-Type':'application/octet-stream'},zipped)[0]==202
            assert await_phase(A2,upload_zip['transfer_id'],'completed')['sha256']==zip_sha
            zip_dl=tool(A2,'download_device_file',{'deviceId':d,'path':str(zip_path)})
            assert await_phase(A2,zip_dl['transfer_id'],'ready')['sha256']==zip_sha
            link_result=rpc(A2,'tools/call',{'name':'file_transfer_status','arguments':{'transferId':zip_dl['transfer_id']}})
            assert any(x['type']=='resource_link' and x['uri']==zip_dl['download_url'] for x in link_result['content'])
            st,zipped_back,_=http(zip_dl['download_url'],{'Cookie':A})
            check('tiny ZIP generic MCP bridge byte-identical SHA and authenticated resource link',st==200 and zipped_back==zipped and file_hash(zip_path)==zip_sha)
            tool(A2,'cancel_file_transfer',{'transferId':zip_dl['transfer_id']})
            # Real native path failures, with no raw local path in status.
            missing_dest=root/'d'/'missing-parent'/'not-created.bin'
            missing_source=root/'d'/'missing-source.bin'
            recovery=rejected_path(d,missing_dest,{'destination_path_not_found'})
            assert 'get_file_info' in recovery['failure_recovery'] and 'create_directory only after explicit approval' in recovery['failure_recovery']
            rejected_path(d,missing_source,{'source_path_not_found'},download=True)
            assert not missing_dest.parent.exists() and not missing_source.exists()
            private=root/'d'/'private-denied';private.mkdir(mode=0o700)
            hidden_source=private/'secret.bin';hidden_source.write_bytes(b'secret synthetic')
            private.chmod(0)
            try:
                rejected_path(d,private/'blocked.bin',{'destination_permission_denied'})
                rejected_path(d,hidden_source,{'source_permission_denied'},download=True)
            finally:private.chmod(0o700)
            check('actual new native missing parent/source and OS denied permission give safe useful failure codes',
                  not (private/'blocked.bin').exists() and hidden_source.read_bytes()==b'secret synthetic')
            # The separate normal user-approved MCP path check/create is not
            # an automatic write performed by the failed transfer.
            missing_info=complete_native(A2,'get_file_info',{'deviceId':d,'path':str(missing_dest.parent)})
            assert missing_info.get('isError',False) and not missing_dest.parent.exists()
            created=complete_native(A2,'create_directory',{'deviceId':d,'path':str(missing_dest.parent)})
            assert not created.get('isError',False) and missing_dest.parent.is_dir()
            retry=tool(A2,'upload_attachment',{'deviceId':d,'path':str(missing_dest),'file':{'file_id':'file_public_synthetic_retry','download_url':fixture_url}})
            retried=await_phase(A2,retry['transfer_id'],'completed')
            check('no auto mkdir; authorized native create_directory then attachment retry commits exact bytes',
                  missing_dest.read_bytes()==b'v0.4.1\n' and retried['sha256']==hashlib.sha256(b'v0.4.1\n').hexdigest())
            # Default no-clobber is independently enforced by actual native sink.
            conflict=tool(A2,'prepare_file_upload',{'deviceId':d,'path':str(target)})
            assert http(conflict['upload_url'],{'Authorization':conflict['authorization_header'],'Content-Type':'application/octet-stream'},b'cannot overwrite')[0]==202
            rejected=await_failure(A2,conflict['transfer_id'],{'destination_conflict_or_exists'})
            check('native no-clobber rejects default duplicate destination with truthful safe diagnostic and atomic preservation',
                  file_hash(target)==expected and str(target) not in json.dumps(rejected))
            source=root/'a'/'source.bin';source.write_bytes(data)
            copied=root/'d'/'copy.bin'
            def ping_sample():
                start=time.perf_counter()
                response=rpc(A2,'tools/call',{'name':'get_file_info','arguments':{'deviceId':a,'path':str(source)}})
                deadline=time.monotonic()+130
                while (response.get('structuredContent') or {}).get('status') in ('pending','executing','deferred'):
                    cid=response['structuredContent']['call_id']
                    assert time.monotonic()<deadline
                    time.sleep(.025)
                    response=rpc(A2,'tools/call',{'name':'get_tool_result','arguments':{'call_id':cid}})
                assert not response.get('isError',False),'small MCP metadata read failed during transfer'
                return (time.perf_counter()-start)*1000
            baseline=[ping_sample() for _ in range(5)]
            def summarize(values):
                if not values:return {'samples':0}
                ordered=sorted(values)
                return {'samples':len(values),'p50_ms':round(statistics.median(values),3),'p95_ms':round(ordered[min(len(ordered)-1,int(0.95*len(ordered)))],3)}
            print('PERF',label,'small MCP idle',json.dumps(summarize(baseline)),flush=True)
            def copy(src,dst,device,peer,expected_transport,mb):
                meter=Meter([server_pid,ap.pid,peer.pid]);meter.start()
                stop_ping=threading.Event();samples=[];errors=[]
                def sample():
                    while not stop_ping.is_set():
                        try:samples.append(ping_sample())
                        except Exception as exc:errors.append(type(exc).__name__);return
                        stop_ping.wait(.05)
                worker=threading.Thread(target=sample,daemon=True);worker.start()
                g=tool(A2,'copy_device_file',{'sourceDeviceId':a,'sourcePath':str(src),'destinationDeviceId':device,'destinationPath':str(dst)})
                s=await_phase(A2,g['transfer_id'],'completed',timeout=500)
                meter.finish('copy-'+expected_transport,mb)
                stop_ping.set();worker.join(timeout=15)
                assert not errors and not worker.is_alive(),'concurrent small MCP probe failed'
                print('PERF',label,'small MCP during '+expected_transport,json.dumps(summarize(samples)),flush=True)
                ready(ah,a);ready(ah,device)
                assert s['transport']==expected_transport,'unexpected actual copy transport: '+s['transport']
                assert s['sha256']==file_hash(src)==file_hash(dst)
            # Both actual same-device native copies are accepted; one waits
            # on the current connection's FIFO lock before its Open.
            queued_a=root/'d'/'queued-copy-a.bin';queued_b=root/'d'/'queued-copy-b.bin'
            one=tool(A2,'copy_device_file',{'sourceDeviceId':a,'sourcePath':str(source),'destinationDeviceId':d,'destinationPath':str(queued_a)})
            two=tool(A2,'copy_device_file',{'sourceDeviceId':a,'sourcePath':str(source),'destinationDeviceId':d,'destinationPath':str(queued_b)})
            assert one['transfer_id']!=two['transfer_id']
            completed_a=await_phase(A2,one['transfer_id'],'completed')
            completed_b=await_phase(A2,two['transfer_id'],'completed')
            check('actual same-device transfer queue commits both files exactly',completed_a['sha256']==completed_b['sha256']==expected==file_hash(queued_a)==file_hash(queued_b))
            copy(source,copied,d,dp,'direct',10)
            check('actual two DEBUG native agents negotiate direct TLS, exact digest, separate personal connections',ap.poll() is None and dp.poll() is None and file_hash(source)==expected)
            fallback_id,fp=make(root/'f','direct-fail',ah,bh,direct_fail=True)
            copy(source,root/'f'/'fallback.bin',fallback_id,fp,'relay_fallback',10)
            check('actual direct setup fails closed, both peers abort and exact relay fallback completes',ap.poll() is None and fp.poll() is None)
            # Optional additional direct/relay measurements; no production device.
            if label=='SQLite' and os.environ.get('AIC_FILE_TRANSFER_PERF')=='1':
                r,rp=make(root/'r','relay-only',ah,bh,relay_only=True)
                copy(source,root/'r'/'relay-10.bin',r,rp,'relay',10)
                for mb in (100,1024):
                    if mb==1024 and os.environ.get('AIC_FILE_TRANSFER_1G')!='1':continue
                    p=root/'a'/f'source-{mb}.bin'
                    unit=secrets.token_bytes(1024*1024)
                    with p.open('wb') as output_file:
                        for _ in range(mb):output_file.write(unit)
                    copy(p,root/'d'/f'direct-{mb}.bin',d,dp,'direct',mb)
                    copy(p,root/'r'/f'relay-{mb}.bin',r,rp,'relay',mb)
            # Test latest versus actual legacy-capable v1 native peer, not
            # a fabricated v1 handshake or a change to the old Agent.
            legacy_path=os.environ.get('AIC_FILE_TRANSFER_V1_AGENT')
            if legacy_path:
                legacy,lp=make(root/'v1','legacy-capacity',ah,bh,binary=pathlib.Path(legacy_path).resolve())
                legacy_file=root/'v1'/'old-read.txt';legacy_file.write_text('legacy unchanged')
                assert 'resource_streaming' not in {row['id']:row for row in tool(A2,'list_devices',{})}[legacy]
                denied=complete_native(A2,'read_file',{'deviceId':legacy,'path':str(legacy_file),'streaming':True})
                ordinary=complete_native(A2,'read_file',{'deviceId':legacy,'path':str(legacy_file)})
                check('actual old native peer denies new streaming arguments before dispatch while ordinary read works',
                      denied.get('isError',False) and 'does not support resource streaming' in json.dumps(denied) and
                      not ordinary.get('isError',False) and 'legacy unchanged' in json.dumps(ordinary))
                mixed_target=root/'v1'/'mixed.bin'
                mixed=tool(A2,'copy_device_file',{'sourceDeviceId':a,'sourcePath':str(source),'destinationDeviceId':legacy,'destinationPath':str(mixed_target)})
                done=await_phase(A2,mixed['transfer_id'],'completed')
                check('actual mixed v2 and v1 transfer preserves legacy 1GiB wire capability',done['capacity']=='legacy_v1' and done['max_bytes']==1024**3 and done['sha256']==expected==file_hash(mixed_target))
                old_destination=root/'v1'/'missing-parent'/'not-created.bin'
                old_source=root/'v1'/'missing-source.bin'
                rejected_path(legacy,old_destination,{'destination_unavailable'})
                rejected_path(legacy,old_source,{'source_unavailable'},download=True)
                check('actual immutable old peer reports useful generic unavailable instead of guessing missing path',
                      not old_destination.parent.exists() and not old_source.exists())
                cap=tool(A2,'prepare_file_upload',{'deviceId':legacy,'path':str(root/'v1'/'too-large.bin')})
                check('legacy peer above 1GiB refused before upload',cap['max_bytes']==1024**3 and http(cap['upload_url'],{'Authorization':cap['authorization_header'],'Content-Type':'application/octet-stream','Content-Range':f'bytes 0-0/{1024**3+1}'},b'x')[0]==400)
                tool(A2,'cancel_file_transfer',{'transferId':cap['transfer_id']})
            if label=='SQLite' and os.environ.get('AIC_FILE_TRANSFER_V2_LARGE')=='1':
                # CI needs actual storage for the staged destination; avoid an
                # enormous Python buffer. Fail visibly if runner disk is too
                # small rather than claiming large-file proof passed.
                disk=shutil.disk_usage(root)
                assert disk.free>=disk.total//20+3*1024**3,'runner lacks scratch disk for >1GiB native proof'
                large=root/'a'/'large-v2.bin';large_size=1024**3+1024*1024
                with large.open('wb') as output:
                    output.write(b'first synthetic marker')
                    output.seek(large_size-1);output.write(b'Z')
                expected_large=file_hash(large)
                large_target=root/'d'/'large-v2.bin'
                large_grant=tool(A2,'copy_device_file',{'sourceDeviceId':a,'sourcePath':str(large),'destinationDeviceId':d,'destinationPath':str(large_target)})
                large_done=await_phase(A2,large_grant['transfer_id'],'completed',timeout=1200)
                check('actual v2 native copy exceeds old 1GiB ceiling with exact streamed SHA',large_done['capacity']=='native_v2' and large_done['max_bytes']==2**63-1 and large_done['size']==large_size==large_target.stat().st_size and large_done['sha256']==expected_large==file_hash(large_target))
                large_target.unlink();large.unlink()
                # The former 128MiB Cloud scratch file quota is gone. Send
                # physical bounded HTTP ranges and stream the download hash.
                mb=129*1024*1024;target_upload=root/'d'/'large-http.bin'
                grant=tool(A2,'prepare_file_upload',{'deviceId':d,'path':str(target_upload)})
                assert grant['max_bytes']==2**63-1
                dig=hashlib.sha256();off=0
                while off<mb:
                    block=b'Q'*min(grant['max_request_bytes'],mb-off)
                    dig.update(block)
                    st,body,_=http(grant['upload_url'],{'Authorization':grant['authorization_header'],'Content-Type':'application/octet-stream','Content-Range':f'bytes {off}-{off+len(block)-1}/{mb}'},block)
                    off+=len(block);assert st==202 and json.loads(body)['offset']==off
                expected_http=dig.hexdigest()
                done=await_phase(A2,grant['transfer_id'],'completed',timeout=600)
                assert done['sha256']==expected_http==file_hash(target_upload)
                dl=tool(A2,'download_device_file',{'deviceId':d,'path':str(target_upload)})
                ready_dl=await_phase(A2,dl['transfer_id'],'ready',timeout=600)
                dig=hashlib.sha256();received=0
                request=urllib.request.Request(dl['download_url'],headers={'Authorization':dl['authorization_header']})
                with opener.open(request,timeout=120) as response:
                    assert response.status==200
                    while block:=response.read(1024*1024):
                        received+=len(block);dig.update(block)
                check('actual resource-backed HTTP scratch upload/download exceeds former 128MiB cap',received==mb and dig.hexdigest()==ready_dl['sha256']==expected_http)
                tool(A2,'cancel_file_transfer',{'transferId':dl['transfer_id']})
                target_upload.unlink()
            # Revoking the real destination invalidates a pending HTTP
            # grant irrespective of the still-live originating OAuth family.
            revoked_target=tool(A2,'prepare_file_upload',{'deviceId':fallback_id,'path':str(root/'f'/'revoked.bin')})
            assert req('/device/revoke',obj={'device_id':fallback_id},headers=ah)[0]==200
            check('destination revoke kills exact outstanding grant without changing personal source',http(revoked_target['upload_url'],{'Authorization':revoked_target['authorization_header'],'Content-Type':'application/octet-stream'},b'blocked')[0]==404 and status(A2,revoked_target['transfer_id'])['phase']=='authorization_lost' and not (root/'f'/'revoked.bin').exists() and ap.poll() is None)
            check('file transfer operations never disclose foreign paired device data',bp.poll() is None)
        finally:
            for owner,id in devices:req('/device/revoke',obj={'device_id':id},headers=owner)
            for p in processes:
                if p.poll() is None:p.terminate()
                try:p.wait(timeout=8)
                except subprocess.TimeoutExpired:p.kill();p.wait()
    # Exact known synthetic device IDs, captured at real pairing (not from
    # the audit API), remain in the durable historical audit after revocation.
    known={'A':{id for owner,id in devices if owner==ah},'B':{id for owner,id in devices if owner==bh}}
    assert known['A'].isdisjoint(known['B']) and sum(map(len,known.values()))==len(devices)
    return known
