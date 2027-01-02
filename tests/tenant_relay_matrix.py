"""Actual named i/o tenant isolation; invoked by tenant_account_http only.
Uses two independently authorized accounts on the same actual DCR client,
real installed ordinary-UID native runtime, and synthetic private files.
No production endpoints or credentials."""
import hashlib,json,os,pathlib,re,secrets,select,subprocess,tempfile,time,uuid,threading,ssl,urllib.request,urllib.parse,http.client

BIN=pathlib.Path(__file__).resolve().parents[1]/'target/debug'

def execute(req,issuer,resource,ca_cert,A,Acsrf,B,Bcsrf,A2,Btoken,shared,check,browser_check=None,prior_audit_devices=None,share_email=None,other_member_token=None,same_member_family_token=None,http_connection=None,renew_access=None,membership_grant=None,scope_owner_id=None):
    assert os.geteuid()!=0 and issuer.startswith('https://localhost:') and resource==issuer+'/mcp'
    mode='full_current_account_v1'
    Aheaders={'Cookie':A,'Origin':issuer,'X-AIC-CSRF':Acsrf}
    Bheaders={'Cookie':B,'Origin':issuer,'X-AIC-CSRF':Bcsrf}
    # Optional earlier native file-transfer fixture returns exact synthetic
    # pair IDs, independently known before querying the durable audit. These
    # legitimate historical rows must survive migration without admitting any
    # unknown or other-account device ID.
    prior_audit_devices=prior_audit_devices or {'A':set(),'B':set()}
    assert set(prior_audit_devices)=={'A','B'} and prior_audit_devices['A'].isdisjoint(prior_audit_devices['B'])
    shared_fixture=os.environ.get('AIC_TEST_SHARED_SPACE')=='1'
    native=pathlib.Path(os.environ['AIC_SHARED_AGENT_BIN']) if shared_fixture else BIN/'agent'
    binary_hash=hashlib.sha256(native.read_bytes()).hexdigest()
    env={**{k:v for k,v in os.environ.items() if not k.startswith('AIC_')},'AIC_TLS_CA':str(ca_cert)}
    if shared_fixture:env['AIC_TEST_SHARED_SPACE']='1'
    def fresh_fixture_access(include_sibling=True):
        nonlocal A2,Btoken,other_member_token,same_member_family_token
        if renew_access is not None:
            A2,Btoken,other_member_token,same_member_family_token=renew_access(include_sibling)
    def tool(token,name,args=None):
        method='tools/list' if name=='__catalog__' else 'tools/call'
        params={} if method=='tools/list' else {'name':name,'arguments':args or {}}
        st,b,h= req('/mcp',obj={'jsonrpc':'2.0','id':905,'method':method,'params':params},
                   headers={'Authorization':'Bearer '+token,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
        # Report bounded protocol/status only, never raw content or credentials.
        ctype=(h.get('Content-Type') or '').split(';')[0]
        if st==200 and ctype=='text/event-stream' and isinstance(b.get('raw'),str):
            # MCP transport permits SSE as advertised in Accept. A single
            # matching JSON-RPC result event is required; no arbitrary raw output.
            events=[]
            for block in b['raw'].replace('\r\n','\n').split('\n\n'):
                data='\n'.join(line[6:] for line in block.splitlines() if line.startswith('data: '))
                if data:
                    event=json.loads(data)
                    if event.get('id')==905:events.append(event)
            if len(events)==1:b=events[0]
        if not (st==200 and 'result' in b):
            auth_hint=h.get('WWW-Authenticate') or ''
            hint=next((v for v in ('invalid_token','insufficient_scope') if v in auth_hint),'none')
            error=b.get('error')
            allowed_error=error if isinstance(error,str) and error in ('authorization_service_unavailable','authorization storage unavailable','owner authentication required') else ('jsonrpc' if isinstance(error,dict) else 'other')
            rpc_code=error.get('code') if isinstance(error,dict) and isinstance(error.get('code'),int) else None
            raise AssertionError(f'actual MCP request failed: status={st},content-type={ctype},auth={hint},error={allowed_error},rpc_code={rpc_code},has_raw={"raw" in b},has_result={"result" in b}')
        return b['result']
    def listing(token):
        result=tool(token,'list_devices')
        assert not result.get('isError',False)
        return {row['id']:row for row in json.loads(result['content'][0]['text'])}
    def owner_rows(headers):
        st,b,_=req('/devices',headers=headers)
        assert st==200 and isinstance(b,list)
        return {row['id']:row for row in b}
    def complete(token,result):
        deadline=time.monotonic()+20
        while True:
            content=result.get('structuredContent') or {}
            if content.get('status') not in ('pending','executing','deferred'):return result
            cid=content.get('call_id');assert cid and time.monotonic()<deadline
            time.sleep(.1);result=tool(token,'get_tool_result',{'call_id':cid})
    def message(result):
        return result['content'][0]['text']
    def wait_ready(headers,id):
        deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            row=owner_rows(headers).get(id,{})
            if row.get('status')=='online':return row
            time.sleep(.1)
        raise AssertionError('actual native runtime not online')
    def read_line_code(p):
        buf=b'';deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            ready,_,_=select.select([p.stdout],[],[],max(0,deadline-time.monotonic()))
            assert ready and p.poll() is None
            chunk=os.read(p.stdout.fileno(),4096)
            assert chunk and len(buf)+len(chunk)<=8192
            buf+=chunk
            codes=re.findall(rb'^Pairing code: ([A-F0-9]{12})\r?$',buf,re.MULTILINE)
            if codes:
                assert len(codes)==1
                return codes[0].decode('ascii')
        raise AssertionError('native pairing code timeout')
    def call_ok(*args):
        p=subprocess.run(list(map(str,args)),env=env,capture_output=True,timeout=20)
        assert p.returncode==0,'actual native command failed'
    processes=[];devices=[]
    with tempfile.TemporaryDirectory(prefix='aic-tenant-actual-') as td:
        td=pathlib.Path(td).resolve();td.chmod(0o700)
        try:
            def create(label,owner,foreign,token):
                root=td/label;root.mkdir(mode=0o700)
                sentinel='synthetic-tenant-'+label+'-'+secrets.token_hex(16)
                (root/'proof.txt').write_text(sentinel)
                prefix=root/'installed'
                call_ok(native,'install','--prefix',prefix,'--sha256',binary_hash,'--relay',issuer,'--root',root,'--name','tenant-'+label,
                        '--access-mode','os-user','--confirm-os-user-access','--allow-remote-https')
                installed=prefix/'agent'
                p=subprocess.Popen([str(installed),'remote','--pair-os-user','--prefix',str(prefix)],env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0)
                processes.append(p)
                code=read_line_code(p)
                st,opts,_=req('/device/verify',obj={'user_code':code},headers=owner)
                check('actual native '+label+' pair immutable account claim',st==200 and opts['requested_access']==mode and 'eligible_clients' not in opts and 'selected_client_id' not in opts)
                unknown='FFFF00000000' if code!='FFFF00000000' else 'EEEE00000000'
                foreign_verify=req('/device/verify',obj={'user_code':code},headers=foreign)[:2]
                check('other account same DCR cannot view claimed '+label+' pair code',foreign_verify==req('/device/verify',obj={'user_code':unknown},headers=foreign)[:2] and foreign_verify[0]==404)
                foreign_approve=req('/device/approve',obj={'user_code':code},headers=foreign)[:2]
                check('other account cannot approve claimed '+label+' pair',foreign_approve==req('/device/approve',obj={'user_code':unknown},headers=foreign)[:2] and foreign_approve[0]==404)
                st,body,_=req('/device/approve',obj={'user_code':code},headers=owner)
                assert st==200 and body=={'approved':True,'requested_access':mode}
                p.communicate(timeout=20);assert p.returncode==0
                receipt=json.loads((prefix/'os-user-pair.json').read_text())
                # Actual receipt is local protected storage; never log token.
                id=receipt['device_id'];uuid.UUID(id)
                devices.append((owner,id))
                check('paired '+label+' is visible only to its verified account',id in owner_rows(owner) and id not in owner_rows(foreign) and id in listing(token))
                launch=(prefix/'launch.json').read_bytes()
                call_ok(installed,'remote','--verify-os-user','--prefix',prefix)
                check('dormant verified '+label+' remains offline',owner_rows(owner)[id]['status']=='offline')
                if os.environ.get('AIC_TEST_SIGNED_UPDATE')=='1':
                    call_ok(installed,'remote','--allow-web-updates','--prefix',prefix)
                runtime=subprocess.Popen([str(installed),'remote','--run-os-user','--prefix',str(prefix)],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                processes.append(runtime)
                row=wait_ready(owner,id)
                check('actual same-account '+label+' active native runtime reports platform',row.get('platform')=='linux' and runtime.poll() is None and (prefix/'launch.json').read_bytes()==launch)
                return id,root,sentinel,runtime,receipt
            a,ar,sa,ap,ra=create('A',Aheaders,Bheaders,A2)
            b,br,sb,bp,rb=create('B',Bheaders,Aheaders,Btoken)
            check('two actual native online devices independently scoped despite same DCR',set(listing(A2))=={a} and set(listing(Btoken))=={b} and set(owner_rows(Aheaders))=={a} and set(owner_rows(Bheaders))=={b})
            if os.environ.get('AIC_TEST_SCOPED_DYNAMIC_ONLY')=='1':
                assert shared_fixture and share_email and scope_owner_id
                c,cr,sc,cp,rc=create('C-dynamic-sibling',Aheaders,Bheaders,A2)
                st,space,_=req('/account/shared-spaces',obj={'name':'Dynamic native fixture'},headers=Aheaders);assert st==200
                sid=space['id'];path='/account/shared-spaces/'+sid;scope='/shared-spaces/'+sid
                st,invite,_=req(path+'/invite',obj={'email':share_email},headers=Aheaders);assert st==200
                assert req('/account/shared-spaces/accept',obj={'token':invite['token']},headers=Bheaders)[0]==200
                member_id=req(path+'/members',headers=Aheaders)[1]['members'][0]['account_id']
                def wait(test,seconds=35):
                    deadline=time.monotonic()+seconds
                    while time.monotonic()<deadline:
                        if test():return
                        time.sleep(.1)
                    raise AssertionError('dynamic native condition not reached')
                def post(path,obj,headers=Aheaders):
                    return req(path,obj=obj,headers=headers)
                st,root,_=post('/device-groups/create',{'name':'Root'});assert st==200;root=root['id']
                st,outside,_=post('/device-groups/create',{'name':'Outside'});assert st==200;outside=outside['id']
                st,leaf,_=post('/device-groups/create',{'name':'Leaf','parent_id':root});assert st==200;leaf=leaf['id']
                assert post('/device-groups/assign',{'device_id':a,'group_id':leaf})[0]==200
                assert post('/device-groups/assign',{'device_id':c,'group_id':outside})[0]==200
                from shared_owner_managed import await_owner_managed_receipt
                st,request,_=post(scope+'/device-requests',{'device_id':a});assert st==200
                await_owner_managed_receipt(ar/'installed',sid,request['share_epoch'],wait)
                rule={'snapshot_device_ids':[],'dynamic_directory_ids':[root],'excluded_device_ids':[]}
                def apply(target,rule):
                    draft=scope+'/scope-drafts/'+target;effect=scope+'/scope-effective/'+target
                    st,d,_=req(draft,headers=Aheaders);assert st==200;d=d['draft']
                    st,e,_=req(effect,headers=Aheaders);assert st==200
                    assert post(draft,{'target_epoch':d['target_epoch'],'revision':d['revision'],'rule':rule})[0]==200
                    payload={'target_epoch':d['target_epoch'],'draft_revision':d['revision']+1,'applied_revision':e['applied_revision']}
                    assert post(effect,payload)[0]==200
                    assert post(effect,payload)[0]==409
                    return req(effect,headers=Aheaders)[1]
                check('dynamic fixture never exposes static apply route',post(scope+'/scope-fixture-pool',{'device_ids':[a]})[0]==404)
                apply(scope_owner_id,rule);check('owner dynamic pool alone never grants member',a not in listing(Btoken))
                apply(member_id,rule);wait(lambda:a in listing(Btoken))
                check('actual dynamic member scope projects confirmed native device',a in listing(Btoken) and c not in listing(Btoken) and b in listing(Btoken) and listing(Btoken)[a]['group_path']==['Root','Leaf'])
                assert post('/device-groups/assign',{'device_id':c,'group_id':root})[0]==200
                effective=req(scope+'/scope-effective/'+member_id,headers=Aheaders)[1]
                check('future descendant pending until exact native local receipt',c in effective['pending_device_ids'] and c not in listing(Btoken))
                st,request,_=post(scope+'/device-requests',{'device_id':c});assert st==200
                await_owner_managed_receipt(cr/'installed',sid,request['share_epoch'],wait);wait(lambda:c in listing(Btoken))
                check('existing native receipt confirmation reconciles explicit dynamic rule',c in listing(Btoken) and a in listing(Btoken))
                if os.environ.get('AIC_DYNAMIC_SCOPE_BROWSER')=='1':
                    from tenant_account_browser import check_dynamic_scope_dashboard
                    check_dynamic_scope_dashboard(issuer,A,B,member_id,check)
                assert post('/device-groups/move',{'group_id':leaf,'parent_id':outside})[0]==200
                check('actual group move revokes losing device while sibling persists',a not in listing(Btoken) and c in listing(Btoken) and b in listing(Btoken))
                assert post('/device-groups/move',{'group_id':leaf,'parent_id':root})[0]==200;wait(lambda:a in listing(Btoken))
                assert post('/device-groups/delete',{'group_id':leaf})[0]==200
                check('actual leaf deletion revokes exact descendant not personal/sibling',a not in listing(Btoken) and c in listing(Btoken) and a in listing(A2))
                return
            if os.environ.get('AIC_TEST_SCOPED_NATIVE_ONLY')=='1':
                assert shared_fixture and share_email
                c,cr,sc,cp,rc=create('C-scoped-sibling',Aheaders,Bheaders,A2)
                st,space,_=req('/account/shared-spaces',obj={'name':'Scoped native fixture'},headers=Aheaders);assert st==200
                sid=space['id'];path='/account/shared-spaces/'+sid
                pool_path='/shared-spaces/'+sid+'/scope-fixture-pool'
                member_path='/shared-spaces/'+sid+'/scope-fixture-member'
                st,invite,_=req(path+'/invite',obj={'email':share_email},headers=Aheaders);assert st==200
                assert req('/account/shared-spaces/accept',obj={'token':invite['token']},headers=Bheaders)[0]==200
                st,members,_=req(path+'/members',headers=Aheaders);assert st==200
                member_id=members['members'][0]['account_id']
                st,draft,_=req('/shared-spaces/'+sid+'/scope-drafts/'+member_id,headers=Aheaders);assert st==200
                parent=draft['draft']['target_epoch']
                assert draft['effective'] is False
                def wait(test,seconds=35):
                    deadline=time.monotonic()+seconds
                    while time.monotonic()<deadline:
                        if test():return
                        time.sleep(.1)
                    raise AssertionError('scoped native condition not reached')
                from shared_owner_managed import await_owner_managed_receipt
                for dev,root in ((a,ar),(c,cr)):
                    st,request,_=req('/shared-spaces/'+sid+'/device-requests',obj={'device_id':dev},headers=Aheaders);assert st==200
                    await_owner_managed_receipt(root/'installed',sid,request['share_epoch'],wait)
                def apply_pool(ids,headers=Aheaders):
                    return req(pool_path,obj={'device_ids':ids},headers=headers)[0]
                def apply_member(ids,headers=Aheaders,epoch=parent):
                    return req(member_path,obj={'member_id':member_id,'parent_epoch':epoch,'device_ids':ids},headers=headers)[0]
                def shared_tool(name,args=None,device=a):
                    return tool(Btoken,name,{'deviceId':device,'space_id':sid,**(args or {})})
                def unpack(result):
                    result=complete(Btoken,result)
                    status=result.get('structuredContent') or {}
                    return status.get('result',result)
                def good(name,args=None,device=a):
                    result=unpack(shared_tool(name,args,device));assert not result.get('isError',False)
                    return result
                check('scoped native receipts alone do not expose either device',
                    a not in listing(Btoken) and c not in listing(Btoken)
                    and shared_tool('read_file',{'path':str(ar/'proof.txt')}).get('isError',False))
                check('scoped fixture apply preserves exact owner CSRF and original owned request boundaries',
                    apply_pool([a],Bheaders)==404 and apply_pool([b])==404
                    and apply_member([a],{'Cookie':A,'Origin':issuer})==401)
                assert apply_pool([a,c])==200
                check('scoped pool alone does not grant member runtime',a not in listing(Btoken) and c not in listing(Btoken))
                assert apply_member([a,c])==200
                wait(lambda:a in listing(Btoken) and c in listing(Btoken))
                check('actual scoped member reads only explicitly selected native devices',
                    sa in message(good('read_file',{'path':str(ar/'proof.txt')}))
                    and sc in message(good('read_file',{'path':str(cr/'proof.txt')},c))
                    and set(listing(Btoken))=={a,b,c}
                    and [sp['id'] for sp in listing(Btoken)[a]['shared_spaces']]==[sid])
                check('scoped device cannot fall back from a wrong explicit space selector',
                    tool(Btoken,'read_file',{'deviceId':a,'space_id':str(uuid.uuid4()),'path':str(ar/'proof.txt')}).get('isError',False))
                # Exact old download capability through real HTTPS transport.
                download=tool(Btoken,'download_device_file',{'deviceId':a,'path':str(ar/'proof.txt'),'spaceId':sid})
                assert not download.get('isError',False)
                dl=json.loads(message(download))
                def transfer_ready():
                    result=tool(Btoken,'file_transfer_status',{'transferId':dl['transfer_id']})
                    return not result.get('isError',False) and json.loads(message(result))['phase']=='ready'
                wait(transfer_ready)
                opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(ca_cert))))
                def old_bytes():
                    try:
                        response=opener.open(urllib.request.Request(dl['download_url'],headers={'Authorization':'Bearer '+Btoken,'X-AIC-Transfer-Capability':dl['transfer_capability'],'Range':'bytes=0-3'}),timeout=10)
                    except urllib.error.HTTPError as error:response=error
                    with response:return response.status,response.read()
                check('scoped actual native HTTP capability can read exact selected bytes',old_bytes()==(206,sa.encode()[:4]))
                bg=good('start_process',{'command':'cat','timeout_ms':100})
                pid=bg['structuredContent']['pid']
                delayed=shared_tool('start_process',{'command':'printf scoped-old-result; sleep 3','timeout_ms':2500})
                call_id=(delayed.get('structuredContent') or {}).get('call_id')
                check('scoped actual deferred call holds exact old instance',bool(call_id))
                assert apply_member([c])==200
                check('selective scoped revoke denies new admission while sibling and personal device survive',
                    shared_tool('read_file',{'path':str(ar/'proof.txt')}).get('isError',False)
                    and a not in listing(Btoken) and c in listing(Btoken) and b in listing(Btoken)
                    and sc in message(good('read_file',{'path':str(cr/'proof.txt')},c)))
                def old_result_closed():
                    value=tool(Btoken,'get_tool_result',{'call_id':call_id})
                    status=(value.get('structuredContent') or {}).get('status')
                    return (value.get('isError',False) or status in ('revoked','denied','interrupted')) and 'scoped-old-result' not in message(value)
                check('selective scoped revoke invalidates exact deferred result and ready file capability',
                    old_result_closed() and old_bytes() in ((404,b''),(404,b'Not Found'))
                    and tool(Btoken,'file_transfer_status',{'transferId':dl['transfer_id']}).get('isError',False))
                def no_process():
                    try:return pathlib.Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].strip().split()[0]=='Z'
                    except (FileNotFoundError,ProcessLookupError):return True
                wait(no_process)
                assert apply_member([a,c])==200
                wait(lambda:a in listing(Btoken))
                check('scoped fresh regrant permits new call but never old result/file handle',
                    sa in message(good('read_file',{'path':str(ar/'proof.txt')}))
                    and old_result_closed() and old_bytes() in ((404,b''),(404,b'Not Found'))
                    and tool(Btoken,'file_transfer_status',{'transferId':dl['transfer_id']}).get('isError',False))
                assert apply_pool([c])==200 and apply_pool([a,c])==200
                check('pool removal/re-add does not restore old grant or touch sibling',a not in listing(Btoken) and c in listing(Btoken) and b in listing(Btoken))
                check('actual owner pairing and original personal access remain intact',a in listing(A2) and c in listing(A2) and ap.poll() is None and cp.poll() is None)
                return
            memory_fixture=os.environ.get('AIC_TEST_DEVICE_MEMORY')=='1'
            if memory_fixture:
                assert membership_grant is not None
                membership_grant('A',int(time.time())-1)
                before=req('/account/usage',headers=Aheaders)[1]
                check('Free account starts with 20,000 calls and no memory',
                      before['limit']==20000 and before['membership']['effective_plan']=='free' and
                      req('/account/device-memory',headers=Aheaders)[1]['entitled'] is False and
                      req('/account/device-memory',obj={'revision':0,'enabled':True},headers=Aheaders)[0]==403)
                membership_grant('A',int(time.time())+86400)
                membership_grant('B',int(time.time())+86400)
                check('Pro grant unlocks memory and unlimited calls immediately',
                      req('/account/usage',headers=Aheaders)[1]['limit'] is None and
                      req('/account/device-memory',headers=Aheaders)[1]['entitled'] is True)
                def memory(token, device, query=None, space=None, entry_id=None, include_content=False):
                    args={'deviceId':device}
                    if query is not None:args['query']=query
                    if space is not None:args['spaceId']=space
                    if entry_id is not None:args['entryId']=entry_id
                    if include_content:args['includeContent']=True
                    result=tool(token,'get_device_memory',args)
                    if result.get('isError',False):return None
                    return json.loads(message(result))
                def switch(headers,enabled):
                    st,value,_=req('/account/device-memory',headers=headers);assert st==200
                    st,result,_=req('/account/device-memory',obj={'revision':value['revision'],'enabled':enabled},headers=headers);assert st==200
                    return result['revision']
                def save_memory(token,device,title,content,probe=None,space=None):
                    before=memory(token,device,'',space)
                    entry={'title':title,'content':content}
                    if probe is not None:entry['probe_path']=str(probe)
                    args={'deviceId':device,'settings_revision':before['settings']['revision'],'revision':before['revision'],'entries':[entry]}
                    if space is not None:args['spaceId']=space
                    return tool(token,'update_device_memory',args)
                def wait_memory_state(token,device,title,state,space=None):
                    deadline=time.monotonic()+12
                    while time.monotonic()<deadline:
                        current=memory(token,device,title,space)
                        if current and current['entries'] and current['entries'][0]['check_state']==state:return current
                        time.sleep(.25)
                    raise AssertionError('device memory metadata state not reached: '+state)
                check('device memory is initially disabled without provisioning any notes',
                    req('/account/device-memory',headers=Aheaders)[1]['enabled'] is False and memory(A2,a) is None)
                assert req('/account/device-memory',obj={'revision':0,'enabled':True},headers={**Aheaders,'X-AIC-CSRF':'invalid'})[0]==401
                assert switch(Aheaders,True)==1 and switch(Bheaders,True)==1
                check('different account cannot obtain device memory by guessed UUID',memory(Btoken,a) is None)
                probe=ar/'synthetic-memory-object'
                probe.write_text('fixture metadata only')
                before_usage=json.loads(message(tool(A2,'get_monthly_usage')))['used']
                check('owner can save personal memory for exact device',not save_memory(A2,a,'Owner personal note','private-owner-fixture',probe).get('isError',False))
                check('brief returns note without full entries', 'private-owner-fixture' in memory(A2,a)['summary'] and not memory(A2,a)['entries'])
                verified=wait_memory_state(A2,a,'Owner personal note','verified')
                check('actual native metadata-only check verified object without charging usage',verified['entries'][0]['checked'] is not None and json.loads(message(tool(A2,'get_monthly_usage')))['used']==before_usage)
                probe.write_text('changed synthetic fixture length')
                check('browser can schedule a current registered metadata probe',req('/device-memory/'+a+'/verify',obj={'settings_revision':verified['settings']['revision']},headers=Aheaders)[0]==200)
                changed=wait_memory_state(A2,a,'Owner personal note','changed')
                entry_id=changed['entries'][0]['id']
                check('changed object suppresses old note body in brief and search preview', 'private-owner-fixture' not in changed['summary'] and 'private-owner-fixture' not in changed['entries'][0]['preview'] and 'content' not in changed['entries'][0])
                check('exact entry read preserves full historical note and status',memory(A2,a,entry_id=entry_id)['entries'][0]['content']=='private-owner-fixture' and memory(A2,a,entry_id=entry_id)['entries'][0]['check_state']=='changed')
                check('exact entry cannot leak across devices or accounts',memory(Btoken,b,entry_id=entry_id) is None and memory(A2,b,entry_id=entry_id) is None)
                check('explicit full-content legacy query preserves complete note', memory(A2,a,'Owner personal note',include_content=True)['entries'][0]['content']=='private-owner-fixture')
                switch(Aheaders,False)
                check('switch off denies MCP but retains browser-managed note', memory(A2,a) is None and req('/device-memory/'+a,headers=Aheaders)[1]['entries'][0]['title']=='Owner personal note')
                switch(Aheaders,True)
                check('switch on restores same personal note',memory(A2,a,entry_id=entry_id)['entries'][0]['content']=='private-owner-fixture')
                membership_grant('A',int(time.time())-1)
                check('Expired Pro immediately denies MCP memory but preserves browser access and existing usage',
                      memory(A2,a) is None and req('/device-memory/'+a,headers=Aheaders)[1]['entries'][0]['content']=='private-owner-fixture' and
                      req('/account/usage',headers=Aheaders)[1]['limit']==20000)
                membership_grant('A',int(time.time())+86400)
                check('Renewed Pro restores the same private note',memory(A2,a,entry_id=entry_id)['entries'][0]['content']=='private-owner-fixture')
            if os.environ.get('AIC_TEST_SIGNED_BUSY')=='1':
                from pathlib import Path
                stage=Path(os.environ['AIC_TEST_BUSY_STAGE_ROOT']).resolve()
                assert stage.is_relative_to(Path(os.environ['RUNNER_TEMP']).resolve()) and not (stage/'.git').exists()
                marker=td/'handoff';package_started=stage/'download-started';package_resume=stage/'download-resume'
                def do_update(device,offer,headers):
                    return req('/device/update',obj={'device_id':device,'offer_id':offer['id']},headers=headers)[:2]
                def unpack(result):
                    result=complete(A2,result)
                    inner=result.get('structuredContent') or {}
                    return inner['result'] if inner.get('status') in ('completed','failed') else result
                a_offer=owner_rows(Aheaders)[a]['update'];b_offer=owner_rows(Bheaders)[b]['update']
                check('current signed Busy devices have independent exact offers',a_offer['version']==b_offer['version']=='v0.3.11')
                delayed=tool(A2,'start_process',{'deviceId':a,'command':'sleep 3','timeout_ms':4000})
                assert (delayed.get('structuredContent') or {}).get('call_id')
                check('actual pending Cloud call blocks signed update before native preparation',
                      do_update(a,a_offer,Aheaders)==(409,{'error':'update_busy'}) and not package_started.exists() and not marker.exists())
                refreshed=owner_rows(Aheaders)[a]['update']
                assert refreshed['id']!=a_offer['id'] and refreshed['version']==a_offer['version']
                assert owner_rows(Bheaders)[b]['update']==b_offer
                assert not unpack(delayed).get('isError',False)
                owned=unpack(tool(A2,'start_process',{'deviceId':a,'command':'sleep 120','timeout_ms':1000}))
                pid=owned['structuredContent']['pid']
                check('native Busy refuses signed Prepare, retains actual owned process and avoids download',
                      do_update(a,refreshed,Aheaders)==(409,{'error':'update_busy'})
                      and any(row['pid']==pid for row in unpack(tool(A2,'list_sessions',{'deviceId':a}))['structuredContent']['sessions'])
                      and not package_started.exists() and not marker.exists())
                fresh=owner_rows(Aheaders)[a]['update']
                check('verified Busy invalidates old offer and provides fresh manual choice without replay',
                      fresh['id']!=refreshed['id'] and fresh['version']==refreshed['version']
                      and do_update(a,refreshed,Aheaders)[0]==409 and not package_started.exists()
                      and owner_rows(Bheaders)[b]['update']==b_offer)
                # Pending Cloud transfer belongs to B independently; no
                # native open or bytes are needed for this busy barrier.
                transfer=tool(Btoken,'prepare_file_upload',{'deviceId':b,'path':str(br/'pending-upload.bin')})
                transfer_id=json.loads(transfer['content'][0]['text'])['transfer_id']
                check('pending transfer also blocks its own signed update and never starts download',
                      do_update(b,b_offer,Bheaders)==(409,{'error':'update_busy'}) and not package_started.exists())
                tool(Btoken,'cancel_file_transfer',{'transferId':transfer_id})
                assert not unpack(tool(A2,'force_terminate',{'deviceId':a,'pid':pid})).get('isError',False)
                deadline=time.monotonic()+10
                while unpack(tool(A2,'list_sessions',{'deviceId':a}))['structuredContent']['sessions']:
                    assert time.monotonic()<deadline;time.sleep(.05)
                assert fresh==owner_rows(Aheaders)[a]['update'] and not marker.exists()
                before_agent=(ar/'installed'/'agent').read_bytes()
                before_pair=(ar/'installed'/'os-user-pair.json').read_bytes()
                results=[]
                thread=threading.Thread(target=lambda:results.append(req('/device/update',obj={'device_id':a,'offer_id':fresh['id'],'background':True},headers=Aheaders)[:2]))
                thread.start()
                try:
                    deadline=time.monotonic()+12
                    while not package_started.exists():
                        assert time.monotonic()<deadline;time.sleep(.03)
                    thread.join(timeout=5)
                    check('background acceptance responds independently before package download resumes',
                          results==[(202,{'status':'requested','version':'v0.3.11'})] and not marker.exists())
                    check('new authenticated page sees accepted progress and other tenant does not',
                          owner_rows(Aheaders)[a].get('update_progress')=={'id':fresh['id'],'version':'v0.3.11','phase':'updating'}
                          and 'update_progress' not in owner_rows(Bheaders)[b])
                    blocked=tool(A2,'read_file',{'deviceId':a,'path':str(ar/'proof.txt')})
                    check('accepted signed update blocks new exact device calls and transfers rather than queueing them',
                          blocked.get('isError',False) and 'device update pending; call was not dispatched' in message(blocked)
                          and tool(A2,'prepare_file_upload',{'deviceId':a,'path':str(ar/'refused-upload.bin')}).get('isError',False)
                          and not (ar/'refused-upload.bin').exists())
                    assert not marker.exists()
                finally:
                    package_resume.touch()
                    thread.join(timeout=25)
                assert not thread.is_alive()
                check('fresh explicit signed handoff request confirmed only as requested, not installed',
                      results==[(202,{'status':'requested','version':'v0.3.11'})])
                ap.wait(timeout=15)
                check('exact inert signed handoff marker closes the generation without replacing installed agent or pairing',
                      ap.returncode==0 and marker.read_text()==fresh['id']
                      and (ar/'installed'/'agent').read_bytes()==before_agent
                      and (ar/'installed'/'os-user-pair.json').read_bytes()==before_pair)
                sibling=complete(Btoken,tool(Btoken,'read_file',{'deviceId':b,'path':str(br/'proof.txt')}))
                check('sibling verified account unaffected',bp.poll() is None and not sibling.get('isError',False) and sb in message(sibling))
                check('old consumed intent cannot replay',do_update(a,fresh,Aheaders)[0] in (404,409))
                return
            if os.environ.get('AIC_TEST_HOT_RELOAD')=='1':
                root=pathlib.Path(os.environ['AIC_TEST_COMPONENT_ROOT']).resolve()
                assert root.is_relative_to(pathlib.Path(os.environ['RUNNER_TEMP']).resolve())
                original=owner_rows(Aheaders)[a]['update']
                assert original['version']=='v0.3.11'
                check('same connected Agent stable repeated offer',owner_rows(Aheaders)[a]['update']==original)
                old_linux=req('/install/linux-release.json')[:2]
                old_win=req('/install/windows-release.json')[:2]
                old_envelope=req('/install/v0.3.11/manifest/linux')[:2]
                assert old_linux[1]['version']==old_win[1]['version']=='v0.3.11'
                assert old_envelope[0]==200
                check('unactivated future manifest unavailable',req('/install/v0.3.12/manifest/linux')[0]==404)
                def publish(text):
                    tmp=root/'linux'/'active.tmp'
                    tmp.write_text(text);tmp.replace(root/'linux'/'active')
                def wait_update(expected):
                    deadline=time.monotonic()+15
                    while time.monotonic()<deadline:
                        row=owner_rows(Aheaders)[a]
                        assert row['status']=='online' and ap.poll() is None and bp.poll() is None
                        offer=row.get('update')
                        if (offer or {}).get('version')==expected:return offer
                        time.sleep(.1)
                    raise AssertionError('hot update transition timeout')
                publish('invalid\n')
                wait_update(None)
                check('invalid pointer suspends new offers but installer retained',req('/install/linux-release.json')[:2]==old_linux)
                check('old offer cannot be claimed during suspension',req('/device/update',obj={'device_id':a,'offer_id':original['id']},headers=Aheaders)[0]==409)
                publish('v0.3.11\n')
                restored=wait_update('v0.3.11')
                assert restored['id']!=original['id']
                publish('v0.3.12\n')
                fresh=wait_update('v0.3.12')
                check('hot reload changes offer on same online native devices',fresh['id']!=restored['id'] and owner_rows(Bheaders)[b]['update']['version']=='v0.3.12')
                check('platform metadata changes independently',req('/install/linux-release.json')[1]['version']=='v0.3.12' and req('/install/windows-release.json')[:2]==old_win)
                check('old exact signed manifest remains available',req('/install/v0.3.11/manifest/linux')[:2]==old_envelope)
                check('superseded offer rejected',req('/device/update',obj={'device_id':a,'offer_id':restored['id']},headers=Aheaders)[0]==409)
                publish('v0.3.11\n')
                wait_update(None)
                check('signed rollback refused, current verified installer retained',req('/install/linux-release.json')[1]['version']=='v0.3.12')
                publish('v0.3.12\n')
                wait_update('v0.3.12')
            if os.environ.get('AIC_TEST_SIGNED_UPDATE')=='1':
                offer=owner_rows(Aheaders)[a]['update']
                second=owner_rows(Bheaders)[b]['update']
                # A copy of B's valid private decision cannot authorize A.
                permission=ar/'installed'/'web-update-consent'
                permission.write_bytes((br/'installed'/'web-update-consent').read_bytes())
                # Only B still has consent now. The first offer must be rejected
                # without stopping its otherwise valid device connection.
                payload={'device_id':a,'offer_id':offer['id']}
                denied=req('/device/update',obj=payload,headers=Bheaders)[:2]
                unknown=req('/device/update',obj={**payload,'device_id':str(uuid.uuid4())},headers=Bheaders)[:2]
                check('other tenant with exact offer cannot update or infer device existence',
                      denied[0]==404 and denied==unknown and owner_rows(Aheaders)[a]['update']==offer)
                check('owner update cannot be redirected to another device',
                      req('/device/update',obj={**payload,'device_id':b},headers=Aheaders)[0]==404)
                check('copied permission from another account rejects update without a handoff',
                      req('/device/update',obj=payload,headers=Aheaders)[0]==409 and
                      not (td/'handoff').exists() and owner_rows(Aheaders)[a]['status']=='online')
                payload={'device_id':b,'offer_id':second['id']}
                expected=(200,{'status':'requested','version':os.environ.get('AIC_TEST_SIGNED_UPDATE_VERSION','v0.3.1')})
                if os.environ.get('AIC_TEST_HOT_RELOAD')=='1':
                    # B's real Agent has received the v0.3.12 offer and TLS
                    # package download is paused. Move the pointer to a newer
                    # signed version while the original exchange is accepted.
                    results=[]
                    thread=threading.Thread(target=lambda:results.append(req('/device/update',obj=payload,headers=Bheaders)[:2]))
                    thread.start()
                    try:
                        deadline=time.monotonic()+15
                        while not (root.parent/'download-started').exists() and time.monotonic()<deadline:time.sleep(.05)
                        assert (root.parent/'download-started').exists()
                        old_manifest=req('/install/v0.3.12/manifest/linux')[:2]
                        assert old_manifest[0]==200
                        publish('v0.3.13\n')
                        assert wait_update('v0.3.13')
                        check('old manifest preserved during accepted in-flight update',req('/install/v0.3.12/manifest/linux')[:2]==old_manifest)
                        name='ai-commander-v0.3.12-linux-x86_64-agent.tar.gz'
                        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(ca_cert))))
                        with opener.open(issuer+'/install/v0.3.12/packages/'+name,timeout=5) as stream:
                            check('old exact signed package preserved while current advanced',stream.read()==(root/'linux/v0.3.12/packages'/name).read_bytes())
                    finally:
                        (root.parent/'download-resume').touch()
                        thread.join(timeout=20)
                    check('accepted old offer completes under newer activation',results==[expected])
                else:
                    check('current tenant can claim own offer once',req('/device/update',obj=payload,headers=Bheaders)[:2]==expected)
                deadline=time.monotonic()+5
                while not (td/'handoff').exists() and time.monotonic()<deadline:time.sleep(.05)
                check('local verification is bound to exact tenant offer',
                      (td/'handoff').read_text()==second['id'] and
                      req('/device/update',obj=payload,headers=Bheaders)[0]==409)
            if browser_check:browser_check()
            fresh_fixture_access()
            for token,own,other,root,sentinel in [(A2,a,b,ar,sa),(Btoken,b,a,br,sb)]:
                result=complete(token,tool(token,'read_file',{'path':str(root/'proof.txt')}))
                check('implicit device resolves only own online device',not result.get('isError',False) and sentinel in message(result))
                result=complete(token,tool(token,'read_file',{'deviceId':own,'path':str(root/'proof.txt')}))
                check('explicit same-tenant actual read succeeds',not result.get('isError',False) and sentinel in message(result))
                wrong=tool(token,'read_file',{'deviceId':other,'path':str(root/'proof.txt')})
                missing=tool(token,'read_file',{'deviceId':str(uuid.uuid4()),'path':str(root/'proof.txt')})
                check('foreign device and unknown device exact generic MCP denial',wrong.get('isError') is True and message(wrong)==message(missing))
                usage=tool(token,'who_am_i')['structuredContent']['usage']
                check('usage counts only own device and retained actual calls',usage['paired_devices']==1 and usage['online_devices']==1 and usage['retained_remote_calls']==2)
                unknown=tool(token,'get_tool_result',{'call_id':str(uuid.uuid4())})
                check('unknown retained result is generic denial',unknown.get('isError') is True)
            def quota(headers):
                st,body,_=req('/account/usage',headers=headers)
                assert st==200
                return body
            before_a=quota(Aheaders);before_b=quota(Bheaders)
            assert before_a['limit']==before_b['limit']==(None if memory_fixture else 10000)
            assert req('/account/usage')[0]==401
            check('MCP usage is free and shows the authenticated account',json.loads(message(tool(A2,'get_monthly_usage',{})))==before_a and quota(Aheaders)==before_a)
            check('successful native file read consumes exactly one account call',
                  not complete(A2,tool(A2,'read_file',{'deviceId':a,'path':str(ar/'proof.txt')})).get('isError',False)
                  and quota(Aheaders)['used']==before_a['used']+1 and quota(Bheaders)==before_b)
            complete(A2,tool(A2,'read_file',{'deviceId':a,'path':str(ar/'absent-quota-test')}))
            check('known device error also consumes a call',quota(Aheaders)['used']==before_a['used']+2)
            assert tool(A2,'read_file',{'deviceId':b,'path':str(br/'proof.txt')}).get('isError',False)
            check('foreign device failure is not billed',quota(Aheaders)['used']==before_a['used']+2 and quota(Bheaders)==before_b)

            # A cloud alias is presentation metadata only, never a new grant.
            launch_before=(ar/'installed'/'launch.json').read_bytes()
            pair_before=(ar/'installed'/'os-user-pair.json').read_bytes()
            payload={'device_id':a,'alias':'华为 服务器 A'}
            check('foreign owner cannot rename existing or unknown device',req('/device/rename',obj=payload,headers=Bheaders)[0]==404 and req('/device/rename',obj={**payload,'device_id':str(uuid.uuid4())},headers=Bheaders)[0]==404)
            check('rename requires browser CSRF',req('/device/rename',obj=payload,headers={'Cookie':A,'Origin':issuer})[0] in (401,403))
            check('rename rejects UUID-shaped aliases',req('/device/rename',obj={**payload,'alias':b},headers=Aheaders)[0]==400)
            check('rename exact owner device',req('/device/rename',obj=payload,headers=Aheaders)[:2]==(200,{'renamed':True,'device_id':a}))
            row=owner_rows(Aheaders)[a]
            mcp=listing(A2)[a]
            check('owner dashboard and MCP aliases are identical with original preserved',all(x['device_name']=='华为 服务器 A' and x['device_alias']=='华为 服务器 A' and x['original_device_name']=='tenant-A' for x in (row,mcp)))
            result=complete(A2,tool(A2,'read_file',{'deviceId':'华为 服务器 a','path':str(ar/'proof.txt')}))
            check('actual MCP by case-insensitive Chinese alias reads only the exact owned device',not result.get('isError',False) and sa in message(result))
            wrong=tool(Btoken,'read_file',{'deviceId':'华为 服务器 A','path':str(br/'proof.txt')})
            missing=tool(Btoken,'read_file',{'deviceId':'nonexistent-alias','path':str(br/'proof.txt')})
            check('foreign alias generic MCP denial',wrong.get('isError') is True and message(wrong)==message(missing))
            check('same display alias allowed in independent account',req('/device/rename',obj={'device_id':b,'alias':'华为 服务器 A'},headers=Bheaders)[0]==200)
            result=complete(Btoken,tool(Btoken,'read_file',{'deviceId':'华为 服务器 A','path':str(br/'proof.txt')}))
            check('same alias resolves to B account only',not result.get('isError',False) and sb in message(result))
            check('rename never modifies local agent launch or paired credential',launch_before==(ar/'installed'/'launch.json').read_bytes() and pair_before==(ar/'installed'/'os-user-pair.json').read_bytes() and ap.poll() is None)
            check('restore default name and retain id',req('/device/rename',obj={'device_id':a,'alias':None},headers=Aheaders)[0]==200 and listing(A2)[a]['device_name']=='tenant-A' and 'device_alias' not in listing(A2)[a])
            check('restore B original name',req('/device/rename',obj={'device_id':b,'alias':None},headers=Bheaders)[0]==200 and listing(Btoken)[b]['device_name']=='tenant-B')
            # Actual paired owner/device, not arbitrary fixture IDs. Pending
            # requests cannot expose or execute shared devices until the
            # explicit native consent protocol is wired.
            st,space,_=req('/account/shared-spaces',obj={'name':'Native fixture share'},headers=Aheaders);assert st==200
            shares='/shared-spaces/'+space['id']+'/device-requests'
            st,pending,_=req(shares,obj={'device_id':a},headers=Aheaders);assert st==200
            epoch=pending['share_epoch'];assert pending['state']=='pending_local_consent' and pending['device_sharing_available']==shared_fixture
            check('actual owner can request exact paired device; duplicate is idempotent',
                  req(shares,obj={'device_id':a},headers=Aheaders)[1]['share_epoch']==epoch)
            check('foreign device cannot be requested nor other-account pending requests inspected',
                  req(shares,obj={'device_id':b},headers=Aheaders)[0]==404 and req(shares,headers=Bheaders)[0]==404)
            check('pending share does not change actual MCP ownership or local pairing',
                  a not in listing(Btoken) and a in listing(A2) and pair_before==(ar/'installed'/'os-user-pair.json').read_bytes())
            check('cancel request requires exact owner and share epoch',
                  req(shares+'/cancel',obj={'device_id':a,'share_epoch':epoch},headers=Bheaders)[0]==404 and
                  req(shares+'/cancel',obj={'device_id':a,'share_epoch':str(uuid.uuid4())},headers=Aheaders)[0]==404 and
                  req(shares+'/cancel',obj={'device_id':a,'share_epoch':epoch},headers=Aheaders)[0]==200)
            check('re-request has distinct epoch; no stale cancellation',
                  req(shares,obj={'device_id':a},headers=Aheaders)[1]['share_epoch']!=epoch and
                  req(shares+'/cancel',obj={'device_id':a,'share_epoch':epoch},headers=Aheaders)[0]==404)
            next_epoch=req(shares,headers=Aheaders)[1]['requests'][0]['share_epoch']
            assert req(shares+'/cancel',obj={'device_id':a,'share_epoch':next_epoch},headers=Aheaders)[0]==200
            if shared_fixture:
                fresh_fixture_access()
                assert share_email
                st,private_group,_=req('/device-groups/create',obj={'name':'Owner private fixture group'},headers=Aheaders);assert st==200
                assert req('/device-groups/assign',obj={'device_id':a,'group_id':private_group['id']},headers=Aheaders)[0]==200
                # Full native TLS fixture: current native pair persists exact
                # per-space receipts without publishing a local UI prompt.
                def await_condition(test,seconds=45):
                    deadline=time.monotonic()+seconds
                    while time.monotonic()<deadline:
                        if test():return
                        time.sleep(.2)
                    raise AssertionError('shared-space fixture condition not reached')
                def confirm_local(root,space_id,epoch):
                    from shared_owner_managed import await_owner_managed_receipt
                    await_owner_managed_receipt(root/'installed',space_id,epoch,await_condition)
                def create_share(label):
                    st,space,_=req('/account/shared-spaces',obj={'name':label},headers=Aheaders);assert st==200
                    sid=space['id'];path='/account/shared-spaces/'+sid
                    st,invite,_=req(path+'/invite',obj={'email':share_email},headers=Aheaders);assert st==200 and not invite['sent']
                    assert req('/account/shared-spaces/accept',obj={'token':invite['token']},headers=Bheaders)[0]==200
                    st,member,_=req(path+'/members',headers=Aheaders);assert st==200
                    member_id=member['members'][0]['account_id']
                    sharepath='/shared-spaces/'+sid+'/device-requests'
                    # Joining an empty space gives no device authority. Check
                    # before the owner requests sharing; new receipts may
                    # be minted asynchronously before the POST returns.
                    assert req('/shared-spaces/'+sid+'/devices',headers=Bheaders)[1]['devices']==[]
                    st,pending,_=req(sharepath,obj={'device_id':a},headers=Aheaders);assert st==200
                    return sid,path,sharepath,pending['share_epoch'],member_id
                first=create_share('Synthetic native share 1')
                def browser_share_devices(sid,headers=Bheaders):
                    status,body,_=req('/shared-spaces/'+sid+'/devices',headers=headers)
                    assert status==200 and body['device_sharing_available'] is True
                    return body['devices']
                check('browser member cannot query foreign space',
                    req('/shared-spaces/'+first[0]+'/devices',headers=Aheaders)[0]==404
                    and req('/shared-spaces/'+str(uuid.uuid4())+'/devices',headers=Bheaders)[0]==404)
                confirm_local(ar,first[0],first[3])
                check('owner shares with exact native capability, no local confirmation or re-pairing',
                    req(first[2],headers=Aheaders)[1]['agent_sharing_modes'][a]=='owner_managed'
                    and pair_before==(ar/'installed'/'os-user-pair.json').read_bytes())
                await_condition(lambda: a in listing(Btoken))
                visible=listing(Btoken)[a]
                assert req('/device/rename',obj={'device_id':a,'alias':'Shared public fixture alias'},headers=Aheaders)[0]==200
                projection=browser_share_devices(first[0])
                check('browser member sees only exact approved public device alias/platform and no private receipt or groups',
                    len(projection)==1 and projection[0]['device_id']==a and projection[0]['device_name']=='Shared public fixture alias'
                    and projection[0]['platform']=='linux' and projection[0]['state']=='approved'
                    and projection[0]['connection'] in ('confirmed','unknown')
                    and set(projection[0])=={'device_id','device_name','platform','state','connection'})
                assert req('/device/rename',obj={'device_id':a,'alias':None},headers=Aheaders)[0]==200
                check('owner-managed receipt exposes one shared device with exact space and no private owner groups',
                    visible['ownership']=='shared' and [x['id'] for x in visible['shared_spaces']]==[first[0]] and
                    'group_id' not in visible and 'group_name' not in visible)
                def unpack_shared(token,result):
                    result=complete(token,result)
                    state=result.get('structuredContent') or {}
                    if state.get('status') in ('completed','failed','denied','revoked','interrupted') and state.get('result') is not None:
                        return state['result']
                    return result
                result=unpack_shared(Btoken,tool(Btoken,'read_file',{'deviceId':'tenant-A','path':str(ar/'proof.txt')}))
                check('real member OAuth family can read through actual delegated native WSS',not result.get('isError',False) and sa in message(result))
                exact=unpack_shared(Btoken,tool(Btoken,'read_file',{'deviceId':a,'path':str(ar/'proof.txt')}))
                check('real member exact device UUID uses same delegated authorization',not exact.get('isError',False) and sa in message(exact))
                if memory_fixture:
                    check('shared member starts with its own empty memory, not owner notes',
                        memory(Btoken,a,'',first[0])['entries']==[])
                    member_usage=json.loads(message(tool(Btoken,'get_monthly_usage')))['used']
                    assert not save_memory(Btoken,a,'Member private note','private-member-fixture',probe=ar/'proof.txt',space=first[0]).get('isError',False)
                    check('actual shared metadata probe stays private and non-metered',
                          wait_memory_state(Btoken,a,'Member private note','verified',first[0])['entries'][0]['checked'] is not None
                          and json.loads(message(tool(Btoken,'get_monthly_usage')))['used']==member_usage)
                    check('same shared device has completely isolated private memory',
                        'private-member-fixture' in memory(Btoken,a,space=first[0])['summary']
                        and 'private-member-fixture' not in str(memory(A2,a,''))
                        and 'private-owner-fixture' not in str(memory(Btoken,a,'',first[0])))

                def scoped(space,name,args=None,token=None):
                    return tool(Btoken if token is None else token,name,{'deviceId':a,'space_id':space,**(args or {})})
                def good(space,name,args=None,token=None):
                    token=Btoken if token is None else token
                    result=unpack_shared(token,scoped(space,name,args,token))
                    assert not result.get('isError',False),name
                    return result
                def owned_pids(space,token=None):
                    return {row['pid'] for row in good(space,'list_sessions',token=token)['structuredContent']['sessions']}
                def alive(pid):
                    try:
                        # A reaped or zombie synthetic child is no longer running.
                        return pathlib.Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].strip().split()[0]!='Z'
                    except (FileNotFoundError,ProcessLookupError):
                        return False
                delayed=scoped(first[0],'start_process',{'command':'printf shared-async-fixture; sleep 2','timeout_ms':1500})
                call_id=(delayed.get('structuredContent') or {}).get('call_id')
                check('shared foreground call returns asynchronous exact call ID after short wait',bool(call_id) and delayed['structuredContent']['status']=='pending')
                check('shared deferred result cannot be queried by owner OAuth or foreign member client',
                    tool(A2,'get_tool_result',{'call_id':call_id}).get('isError',False) and
                    (not other_member_token or tool(other_member_token,'get_tool_result',{'call_id':call_id}).get('isError',False)))
                completed=complete(Btoken,delayed)
                check('shared asynchronous result rechecks exact member authority and returns actual native output',
                    completed['structuredContent']['status']=='completed' and 'shared-async-fixture' in message(completed))
                destination=ar/'shared-native-write.txt'
                good(first[0],'write_file',{'path':str(destination),'content':'synthetic delegated write'})
                check('real shared member file write executes in exact owner OS scope',destination.read_text()=='synthetic delegated write')
                check('real shared member directory operation returns actual file',destination.name in message(good(first[0],'list_directory',{'path':str(ar)})))
                search_id=good(first[0],'start_search',{'path':str(ar),'pattern':'shared-native-write','searchType':'files'})['structuredContent']['sessionId']
                check('shared search handle persists in exact member family',not scoped(first[0],'get_more_search_results',{'sessionId':search_id}).get('isError',False))
                first_pid=good(first[0],'start_process',{'command':'cat','timeout_ms':100})['structuredContent']['pid']
                check('shared member background process persists across exact MCP calls',
                    first_pid in owned_pids(first[0]) and alive(first_pid))
                check('ordinary owner OAuth and member own device cannot see delegated MCP handles',
                    first_pid not in {row['pid'] for row in complete(A2,tool(A2,'list_sessions',{'deviceId':a}))['structuredContent']['sessions']} and
                    first_pid not in {row['pid'] for row in complete(Btoken,tool(Btoken,'list_sessions',{'deviceId':b}))['structuredContent']['sessions']})
                if other_member_token:
                    check('another OAuth client of same member cannot address delegated handle',
                        first_pid not in owned_pids(first[0],other_member_token) and
                        scoped(first[0],'read_process_output',{'pid':first_pid,'timeout_ms':100},other_member_token).get('isError',False))
                st,audit,_=req(first[1]+'/audit',headers=Aheaders);assert st==200
                check('shared runtime audit records real member/device and outcome without command or output',
                    any(row['actor_account_id']==first[4] and row['device_id']==a and row['tool']=='read_file' and row['outcome']=='completed'
                        and set(row)=={'id','actor_account_id','device_id','tool','outcome','created'} for row in audit['rows']))
                second=create_share('Synthetic native share 2')
                confirm_local(ar,second[0],second[3])
                await_condition(lambda:len(listing(Btoken).get(a,{}).get('shared_spaces',[]))==2)
                visible=listing(Btoken)
                check('same device shared through two spaces is listed once',a in visible and
                    {x['id'] for x in visible[a]['shared_spaces']}=={first[0],second[0]})
                check('browser projections of two spaces remain individually scoped without other-space IDs',
                    [x['device_id'] for x in browser_share_devices(first[0])]==[a]
                    and [x['device_id'] for x in browser_share_devices(second[0])]==[a]
                    and all(set(x)=={'device_id','device_name','platform','state','connection'} for x in browser_share_devices(first[0])+browser_share_devices(second[0])))
                filtered=json.loads(message(tool(Btoken,'list_devices',{'space_id':first[0]})))
                check('shared MCP filters by exact space ID without private groups',len(filtered)==1 and filtered[0]['id']==a and
                    [x['id'] for x in filtered[0]['shared_spaces']]==[first[0]])
                filtered_name=json.loads(message(tool(Btoken,'list_devices',{'space_name':'Synthetic native share 2'})))
                check('shared MCP filters by space name',len(filtered_name)==1 and filtered_name[0]['id']==a and
                    [x['id'] for x in filtered_name[0]['shared_spaces']]==[second[0]])
                check('ambiguous multiple-space handle request requires exact space selector',
                    tool(Btoken,'list_sessions',{'deviceId':a}).get('isError',False))
                # Actual relay copy on independent native endpoints. Use small
                # synthetic binary and exact selected spaces, not real devices.
                source_a=ar/'shared-copy-source.bin';source_b=br/'owned-copy-source.bin'
                source_a.write_bytes(os.urandom(2*1024*1024+71));source_b.write_bytes(os.urandom(1024*1024+17))
                def copy_args(src_id,src,dst_id,dst,src_space=None,dst_space=None):
                    args={'sourceDeviceId':src_id,'sourcePath':str(src),'destinationDeviceId':dst_id,'destinationPath':str(dst)}
                    if src_space:args['sourceSpaceId']=src_space
                    if dst_space:args['destinationSpaceId']=dst_space
                    return args
                def shared_copy(args,src,dst):
                    result=tool(Btoken,'copy_device_file',args)
                    assert not result.get('isError',False),'delegated copy refused'
                    transfer=json.loads(message(result));tid=transfer['transfer_id']
                    assert tool(A2,'file_transfer_status',{'transferId':tid}).get('isError',False)
                    assert tool(A2,'cancel_file_transfer',{'transferId':tid}).get('isError',False)
                    if other_member_token:
                        assert tool(other_member_token,'file_transfer_status',{'transferId':tid}).get('isError',False)
                        assert tool(other_member_token,'cancel_file_transfer',{'transferId':tid}).get('isError',False)
                    deadline=time.monotonic()+40
                    while time.monotonic()<deadline:
                        status=tool(Btoken,'file_transfer_status',{'transferId':tid})
                        assert not status.get('isError',False),'exact delegated status failed'
                        status=json.loads(message(status))
                        if status['phase']=='completed':
                            assert status['transport']=='relay' and dst.read_bytes()==src.read_bytes()
                            assert status['sha256']==hashlib.sha256(src.read_bytes()).hexdigest()
                            return tid
                        assert status['phase'] not in ('failed','cancelled','interrupted'),status['phase']
                        time.sleep(.1)
                    raise AssertionError('delegated copy did not finish')
                check('ambiguous delegated source is rejected without side effect',
                    tool(Btoken,'copy_device_file',copy_args(a,source_a,b,br/'ambiguous-copy.bin')).get('isError',False) and not (br/'ambiguous-copy.bin').exists())
                copy_out=br/'shared-to-owned.bin'
                outbound=shared_copy(copy_args(a,source_a,b,copy_out,src_space=first[0]),source_a,copy_out)
                check('actual shared to owned binary relay copy verified SHA and exact actor',copy_out.exists())
                copy_in=ar/'owned-to-shared.bin'
                shared_copy(copy_args(b,source_b,a,copy_in,dst_space=second[0]),source_b,copy_in)
                check('actual owned to shared binary relay copy verified SHA',copy_in.exists())
                if os.environ.get('AIC_TEST_SHARED_HTTP')=='1':
                    fresh_fixture_access()
                    # Real shared HTTPS bytes are delivered only with both the
                    # same exact OAuth family and one-file capability. Browser
                    # login and separate family (even on the same account) fail.
                    class SharedNoRedirect(urllib.request.HTTPRedirectHandler):
                        def redirect_request(self,*args,**kwargs):return None
                    tls=ssl.create_default_context(cafile=ca_cert)
                    Connection=http_connection or http.client.HTTPSConnection
                    class SharedHTTPS(urllib.request.HTTPSHandler):
                        def https_open(self,request):return self.do_open(Connection,request,context=self._context)
                    # The native WireProxy is intentionally cut by family tests.
                    # Reuse tenant_account_http's backend transport for HTTP data
                    # requests while retaining the canonical HTTPS Host and SNI.
                    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),SharedHTTPS(context=tls),SharedNoRedirect())
                    def transfer_http(url,headers,data=None):
                        assert url.startswith(issuer+'/file-transfer/')
                        try: response=opener.open(urllib.request.Request(url,headers=headers,data=data),timeout=25)
                        except urllib.error.HTTPError as error:response=error
                        with response:return response.status,response.read(),response.headers
                    def http_headers(grant,token=None):
                        token=Btoken if token is None else token
                        assert grant['authorization_scheme']=='Bearer' and grant['transfer_capability_header']=='X-AIC-Transfer-Capability'
                        assert 'authorization_header' not in grant
                        return {'Authorization':'Bearer '+token,'X-AIC-Transfer-Capability':grant['transfer_capability']}
                    def shared_transfer(name,path,space,token=None):
                        token=Btoken if token is None else token
                        result=tool(token,name,{'deviceId':a,'path':str(path),'spaceId':space})
                        assert not result.get('isError',False),'shared HTTPS transfer refused'
                        return json.loads(message(result))
                    def transfer_phase(grant,phase):
                        deadline=time.monotonic()+40
                        while time.monotonic()<deadline:
                            result=tool(Btoken,'file_transfer_status',{'transferId':grant['transfer_id']})
                            assert not result.get('isError',False),'shared HTTPS status refused'
                            status=json.loads(message(result))
                            if status['phase']==phase:return status
                            assert status['phase'] not in ('failed','cancelled','interrupted','completed','ready'),status['phase']
                            time.sleep(.1)
                        raise AssertionError('shared transfer phase timeout')
                    data=source_a.read_bytes()
                    upload_target=ar/'shared-http-upload.bin'
                    bad=tool(Btoken,'prepare_file_upload',{'deviceId':a,'path':str(upload_target)})
                    check('shared HTTP upload denies ambiguous space without changing target',bad.get('isError',False) and not upload_target.exists())
                    up=shared_transfer('prepare_file_upload',upload_target,first[0])
                    url=up['upload_url'];headers=http_headers(up)|{'Content-Type':'application/octet-stream'}
                    cap=up['transfer_capability']
                    check('shared HTTP upload denies capability-only, bearer-only, owner cookies and foreign actors',
                        transfer_http(url,{'Authorization':'AICTransfer '+cap,'Content-Type':'application/octet-stream'},b'x')[0]==404 and
                        transfer_http(url,{'Authorization':'Bearer '+Btoken,'Content-Type':'application/octet-stream'},b'x')[0]==404 and
                        transfer_http(url,{'Cookie':B,'X-AIC-Transfer-Capability':cap,'Content-Type':'application/octet-stream'},b'x')[0]==404 and
                        transfer_http(url,http_headers(up,A2)|{'Content-Type':'application/octet-stream'},b'x')[0]==404 and
                        (not other_member_token or transfer_http(url,http_headers(up,other_member_token)|{'Content-Type':'application/octet-stream'},b'x')[0]==404) and
                        (not same_member_family_token or transfer_http(url,http_headers(up,same_member_family_token)|{'Content-Type':'application/octet-stream'},b'x')[0]==404))
                    half=len(data)//2
                    st,body,_=transfer_http(url,headers|{'Content-Range':f'bytes 0-{half-1}/{len(data)}'},data[:half])
                    assert st==202 and json.loads(body)['offset']==half and not upload_target.exists()
                    assert transfer_http(url,headers|{'Content-Range':f'bytes 0-0/{len(data)}'},b'x')[0]==409
                    assert transfer_http(url,headers|{'Content-Range':f'bytes {half}-{len(data)-1}/{len(data)}'},data[half:])[0]==202
                    state=transfer_phase(up,'completed')
                    check('shared member HTTP resumable upload commits native destination bytes exactly once',
                        upload_target.read_bytes()==data and state['sha256']==hashlib.sha256(data).hexdigest())
                    dl=shared_transfer('download_device_file',upload_target,second[0]);transfer_phase(dl,'ready')
                    du=dl['download_url'];dh=http_headers(dl)
                    st,body,rh=transfer_http(du,dh|{'Range':'bytes=100-299'})
                    check('shared member HTTP download range contains exactly selected bytes',
                        st==206 and body==data[100:300] and rh['Content-Range']==f'bytes 100-299/{len(data)}')
                    check('shared HTTP download denies capability-only, bearer-only, owner cookies and foreign families without bytes',
                        all(status==404 and body in (b'',b'Not Found') for status,body,_ in (transfer_http(du,h|{'Range':'bytes=100-299'}) for h in [
                            {'Authorization':'AICTransfer '+dl['transfer_capability']},{'Authorization':'Bearer '+Btoken},
                            {'Cookie':B,'X-AIC-Transfer-Capability':dl['transfer_capability']},http_headers(dl,A2),
                            *([http_headers(dl,other_member_token)] if other_member_token else []),
                            *([http_headers(dl,same_member_family_token)] if same_member_family_token else [])])))
                    if same_member_family_token:
                        assert a in listing(same_member_family_token)
                        check('same account and exact same MCP client but independent OAuth family cannot access shared HTTP bytes or claim status',
                            transfer_http(du,http_headers(dl,same_member_family_token)|{'Range':'bytes=100-299'})[:2] in ((404,b''),(404,b'Not Found')) and
                            tool(same_member_family_token,'file_transfer_status',{'transferId':dl['transfer_id']}).get('isError',False))
                    def http_audit_complete(space,operation):
                        st,audit,_=req(space[1]+'/audit',headers=Aheaders)
                        return st==200 and any(row['actor_account_id']==space[4] and row['device_id']==a and
                            row['tool']==operation and row['outcome']=='completed' and
                            set(row)=={'id','actor_account_id','device_id','tool','outcome','created'} for row in audit['rows'])
                    await_condition(lambda:http_audit_complete(first,'file_transfer.http_upload') and http_audit_complete(second,'file_transfer.http_download'))
                    check('shared HTTPS transfer audit reports exact member and device with no file payload',
                        http_audit_complete(first,'file_transfer.http_upload') and http_audit_complete(second,'file_transfer.http_download'))
                    # Ready download and stalled upload under a third sharing
                    # epoch. Revoke while the HTTP request is waiting for bytes.
                    http_space=create_share('Synthetic HTTP revoke')
                    confirm_local(ar,http_space[0],http_space[3]);await_condition(lambda:len(listing(Btoken)[a]['shared_spaces'])==3)
                    pending_path=ar/'shared-http-revoked.bin'
                    pending=shared_transfer('prepare_file_upload',pending_path,http_space[0])
                    ready_dl=shared_transfer('download_device_file',upload_target,http_space[0]);transfer_phase(ready_dl,'ready')
                    u=urllib.parse.urlsplit(pending['upload_url'])
                    conn=Connection(u.hostname,u.port,context=tls,timeout=10)
                    try:
                        conn.putrequest('POST',u.path)
                        for k,v in (http_headers(pending)|{'Content-Type':'application/octet-stream','Content-Length':str(len(data)),'Content-Range':f'bytes 0-{len(data)-1}/{len(data)}'}).items():conn.putheader(k,v)
                        conn.endheaders();conn.send(data[:half])
                        def got_partial_upload():
                            result=tool(Btoken,'file_transfer_status',{'transferId':pending['transfer_id']})
                            return not result.get('isError',False) and json.loads(message(result)).get('bytes_transferred',0)>0
                        await_condition(got_partial_upload)
                        assert req(http_space[1]+'/remove',obj={'account_id':http_space[4]},headers=Aheaders)[0]==200
                        try:
                            conn.send(data[half:]);response=conn.getresponse()
                            assert response.status!=202
                            response.read()
                        except (OSError,http.client.HTTPException):pass
                    finally:conn.close()
                    check('shared membership revocation cancels stalled HTTP upload and prevents native commit',
                        not pending_path.exists() and transfer_http(pending['upload_url'],http_headers(pending)|{'Content-Type':'application/octet-stream'},b'x')[0]==404)
                    check('revoked space cannot retrieve previously ready shared bytes or status',
                        transfer_http(ready_dl['download_url'],http_headers(ready_dl)|{'Range':'bytes=0-255'})[:2] in ((404,b''),(404,b'Not Found')) and
                        tool(Btoken,'file_transfer_status',{'transferId':ready_dl['transfer_id']}).get('isError',False))
                    check('sibling shared space download and primary owner scope survive exact revoke',
                        transfer_http(du,dh|{'Range':'bytes=0-511'})[:2]==(206,data[:512]) and a in listing(A2) and b in listing(Btoken))
                    assert req(http_space[2]+'/cancel',obj={'device_id':a,'share_epoch':http_space[3]},headers=Aheaders)[0]==200
                    # A device share withdrawal (not membership removal) must
                    # revoke exactly its staged bytes and ready range as well.
                    device_http=create_share('Synthetic HTTP device withdrawal')
                    confirm_local(ar,device_http[0],device_http[3]);await_condition(lambda:len(listing(Btoken)[a]['shared_spaces'])==3)
                    pending_device_path=ar/'shared-http-device-withdrawn.bin'
                    pending_device=shared_transfer('prepare_file_upload',pending_device_path,device_http[0])
                    device_headers=http_headers(pending_device)|{'Content-Type':'application/octet-stream'}
                    assert transfer_http(pending_device['upload_url'],device_headers|{'Content-Range':f'bytes 0-{half-1}/{len(data)}'},data[:half])[0]==202
                    device_dl=shared_transfer('download_device_file',upload_target,device_http[0]);transfer_phase(device_dl,'ready')
                    assert req(device_http[2]+'/cancel',obj={'device_id':a,'share_epoch':device_http[3]},headers=Aheaders)[0]==200
                    check('device share withdrawal prevents HTTP range continuation and native commit',
                        transfer_http(pending_device['upload_url'],device_headers|{'Content-Range':f'bytes {half}-{half}/{len(data)}'},data[half:half+1])[0]==404 and not pending_device_path.exists() and
                        transfer_http(device_dl['download_url'],http_headers(device_dl)|{'Range':'bytes=0-255'})[:2] in ((404,b''),(404,b'Not Found')))
                    check('independent sibling range stays readable after device share withdrawal',
                        transfer_http(du,dh|{'Range':'bytes=512-1023'})[:2]==(206,data[512:1024]) and a in listing(A2))
                    # Keep the provider's public-only security policy; fixture
                    # traffic never reaches a real URL or a private network.
                    check('shared attachment provider path still refuses private URL without creating any file',
                        tool(Btoken,'upload_attachment',{'deviceId':a,'spaceId':first[0],'path':str(pending_path),'file':{'file_id':'fixture','download_url':'https://127.0.0.1/private'}}).get('isError',False) and not pending_path.exists())
                    if os.environ.get('AIC_TEST_SHARED_ATTACHMENT')=='1':
                        fresh_fixture_access()
                        from shared_attachment_matrix import execute as attachment_execute
                        def create_revocable_attachment(kind):
                            share=create_share('Synthetic attachment revocation '+kind)
                            confirm_local(ar,share[0],share[3])
                            await_condition(lambda:share[0] in {sp['id'] for sp in listing(Btoken)[a]['shared_spaces']})
                            withdrawn=False
                            def withdraw():
                                nonlocal withdrawn
                                if not withdrawn:
                                    assert req(share[2]+'/cancel',obj={'device_id':a,'share_epoch':share[3]},headers=Aheaders)[0]==200
                                    withdrawn=True
                            def revoke():
                                if kind=='member':
                                    assert req(share[1]+'/remove',obj={'account_id':share[4]},headers=Aheaders)[0]==200
                                else:withdraw()
                            def cleanup():
                                withdraw()
                                await_condition(lambda:share[0] not in {sp['id'] for sp in listing(Btoken)[a]['shared_spaces']})
                            return share[0],revoke,cleanup
                        def revoke_attachment_family():
                            assert req('/revoke',form={'token':same_member_family_token,'client_id':shared})[0]==200
                        attachment_execute(start=tool,status=tool,member=Btoken,owner=A2,
                            other_family=same_member_family_token,device=a,root=ar,primary=first[0],sibling=second[0],
                            create_revocable=create_revocable_attachment,check=check,
                            revoke_other_family=revoke_attachment_family if same_member_family_token else None)
                # The attachment fixture explicitly revokes the independent
                # same-member family. Only refresh the surviving families.
                fresh_fixture_access(False)
                c,cr,sc,cp,rc=create('C-shared-copy',Aheaders,Bheaders,A2)
                st,additional,_=req(second[2],obj={'device_id':c},headers=Aheaders);assert st==200
                confirm_local(cr,second[0],additional['share_epoch']);await_condition(lambda:c in listing(Btoken))
                copy_double=cr/'shared-double.bin'
                shared_copy(copy_args(a,source_a,c,copy_double,first[0],second[0]),source_a,copy_double)
                check('actual two independently shared devices relay copy verified SHA',copy_double.exists())
                def transfer_audit_complete(space,device,operation):
                    st,audit,_=req(space[1]+'/audit',headers=Aheaders)
                    return st==200 and any(row['actor_account_id']==space[4] and row['device_id']==device and
                        row['tool']==operation and row['outcome']=='completed' and
                        set(row)=={'id','actor_account_id','device_id','tool','outcome','created'} for row in audit['rows'])
                await_condition(lambda:transfer_audit_complete(first,a,'copy_device_file.source') and
                    transfer_audit_complete(second,c,'copy_device_file.destination'))
                check('shared copy audit uses real member identity and distinct endpoint role without file bytes',
                    transfer_audit_complete(first,a,'copy_device_file.source') and
                    transfer_audit_complete(second,c,'copy_device_file.destination'))

                assert req(second[2]+'/cancel',obj={'device_id':c,'share_epoch':additional['share_epoch']},headers=Aheaders)[0]==200
                assert req('/device/revoke',obj={'device_id':c},headers=Aheaders)[0]==200
                cp.terminate();cp.wait(timeout=10)
                await_condition(lambda:c not in listing(Btoken))
                second_pid=good(second[0],'start_process',{'command':'cat','timeout_ms':100})['structuredContent']['pid']
                check('same actor can retain independent native handle namespaces for two spaces',
                    first_pid in owned_pids(first[0]) and second_pid in owned_pids(second[0]) and
                    first_pid not in owned_pids(second[0]) and second_pid not in owned_pids(first[0]) and first_pid!=second_pid)
                check('cross-space delegated process and search handles are denied',
                    scoped(second[0],'read_process_output',{'pid':first_pid,'timeout_ms':100}).get('isError',False) and
                    scoped(second[0],'get_more_search_results',{'sessionId':search_id}).get('isError',False))
                # Revoke a separate exact shared membership after actual binary
                # data reached the destination stage. The other two spaces and
                # owner/member personal connections must remain usable.
                fresh_fixture_access(False)
                revoke_space=create_share('Synthetic transfer revoke fixture')
                confirm_local(ar,revoke_space[0],revoke_space[3])
                await_condition(lambda:len(listing(Btoken)[a]['shared_spaces'])==3)
                big=ar/'shared-revoke-source.bin'
                with big.open('wb') as f:f.truncate(256*1024*1024+43)
                target=br/'shared-revoke-target.bin'
                started=tool(Btoken,'copy_device_file',copy_args(a,big,b,target,src_space=revoke_space[0]))
                assert not started.get('isError',False)
                mid=json.loads(message(started))['transfer_id']
                observed_data=False
                deadline=time.monotonic()+100
                while time.monotonic()<deadline:
                    state=tool(Btoken,'file_transfer_status',{'transferId':mid})
                    assert not state.get('isError',False)
                    state=json.loads(message(state))
                    if state['phase']=='transferring' and 0<state['bytes_transferred']<state['size']:
                        observed_data=True;break
                    assert state['phase'] not in ('completed','failed','cancelled','interrupted'),state['phase']
                    time.sleep(.05)
                assert observed_data,'fixture did not reach active staged write'
                assert req(revoke_space[1]+'/remove',obj={'account_id':revoke_space[4]},headers=Aheaders)[0]==200
                check('shared transfer member revocation removes status and cancel authority',
                    tool(Btoken,'file_transfer_status',{'transferId':mid}).get('isError',False) and
                    tool(Btoken,'cancel_file_transfer',{'transferId':mid}).get('isError',False))
                assert not target.exists()
                await_condition(lambda:len(listing(Btoken)[a]['shared_spaces'])==2)
                check('revoked active shared transfer preserves unrelated owner and sibling spaces',
                    first_pid in owned_pids(first[0]) and second_pid in owned_pids(second[0]) and
                    alive(first_pid) and alive(second_pid) and a in listing(A2) and b in listing(Btoken) and not target.exists())
                assert req(revoke_space[2]+'/cancel',obj={'device_id':a,'share_epoch':revoke_space[3]},headers=Aheaders)[0]==200
                # Exercise destination-side revocation during the actual
                # Cloud Finish phase (native hashes staged bytes before commit).
                # Never expose a successful result to the revoked actor, and
                # distinguish a possible already-completed atomic commit from
                # an uncommitted partial file. No replay or destination deletion.
                fresh_fixture_access(False)
                finish_space=create_share('Synthetic transfer finish revoke')
                confirm_local(ar,finish_space[0],finish_space[3])
                await_condition(lambda:len(listing(Btoken)[a]['shared_spaces'])==3)
                finish_source=br/'shared-finish-source.bin'
                with finish_source.open('wb') as f:f.truncate(256*1024*1024+91)
                finish_target=ar/'shared-finish-target.bin'
                finish_started=tool(Btoken,'copy_device_file',copy_args(b,finish_source,a,finish_target,dst_space=finish_space[0]))
                assert not finish_started.get('isError',False)
                finish_id=json.loads(message(finish_started))['transfer_id']
                deadline=time.monotonic()+100
                seen_finish=False
                while time.monotonic()<deadline:
                    state=tool(Btoken,'file_transfer_status',{'transferId':finish_id})
                    assert not state.get('isError',False)
                    state=json.loads(message(state))
                    if state['phase']=='finishing':
                        seen_finish=True;break
                    assert state['phase'] not in ('completed','failed','cancelled','interrupted'),state['phase']
                    time.sleep(.05)
                assert seen_finish, ('fixture did not reach exact Finish phase',state.get('phase'),state.get('bytes_transferred'),state.get('size'))
                assert req(finish_space[1]+'/remove',obj={'account_id':finish_space[4]},headers=Aheaders)[0]==200
                check('member removed while destination Finish in flight cannot observe status or replay cancellation',
                    tool(Btoken,'file_transfer_status',{'transferId':finish_id}).get('isError',False) and
                    tool(Btoken,'cancel_file_transfer',{'transferId':finish_id}).get('isError',False))
                # Ordinary same-device call queues behind final exact cleanup.
                # Existing sibling contexts must be preserved through the hash.
                check('destination Finish revoke preserves unrelated shared handles and personal device scopes',
                    first_pid in owned_pids(first[0]) and second_pid in owned_pids(second[0]) and
                    alive(first_pid) and alive(second_pid) and a in listing(A2) and b in listing(Btoken))
                def hash_file(path):
                    digest=hashlib.sha256()
                    with path.open('rb') as f:
                        while chunk:=f.read(1024*1024):digest.update(chunk)
                    return digest.hexdigest()
                # If native atomic rename won the race before revocation,
                # the owner may observe one complete file, not a partial or
                # replayed result. Cloud never returns success to old member.
                check('Finish revocation never leaves a partial committed destination',
                    not finish_target.exists() or
                    (finish_target.stat().st_size==finish_source.stat().st_size and hash_file(finish_target)==hash_file(finish_source)))
                assert req(finish_space[2]+'/cancel',obj={'device_id':a,'share_epoch':finish_space[3]},headers=Aheaders)[0]==200
                # Delegated resource continuation is exact to the negotiated
                # native family, not merely the same OS device or account.
                fresh_fixture_access(False)
                stream_sample=ar/'shared-stream-sample.txt'
                stream_sample.write_text('shared stream fixture marker\n'*1000)
                stream_args={'path':str(stream_sample),'streaming':True,'byteLength':4096}
                stream_first=good(first[0],'read_file',stream_args)['structuredContent']
                first_cursor=stream_first['nextCursor']
                check('shared native streamed file first page returns exact cursor and offset',
                    bool(first_cursor) and stream_first['byteOffset']==0)
                if other_member_token:
                    foreign_cursor=unpack_shared(other_member_token,scoped(first[0],'read_file',stream_args|{'cursor':first_cursor},other_member_token))
                    check('another OAuth client cannot consume shared file cursor',foreign_cursor.get('isError',False))
                stream_next=good(first[0],'read_file',stream_args|{'cursor':first_cursor})['structuredContent']
                check('same member and exact space continues streamed native file at next byte offset',
                    stream_next['byteOffset']==4096 and bool(stream_next['nextCursor']))
                first_cursor=stream_next['nextCursor']

                stream_search_root=ar/'shared-stream-search'
                stream_search_root.mkdir()
                for n in range(3):
                    (stream_search_root/f'stream-hit-{n}.txt').write_text('synthetic fixture')
                stream_search=good(first[0],'start_search',{
                    'path':str(stream_search_root),'pattern':'stream-hit',
                    'searchType':'files','streaming':True,
                })['structuredContent']['sessionId']
                def search_page(space,search,offset=0,token=None):
                    token=Btoken if token is None else token
                    return good(space,'get_more_search_results',{
                        'sessionId':search,'offset':offset,'ackOffset':offset,'length':1,
                    },token)['structuredContent']
                first_page={}
                def first_search_ready():
                    first_page.update(search_page(first[0],stream_search))
                    return first_page.get('nextOffset',0)>0
                await_condition(first_search_ready,seconds=10)
                search_offset=first_page['nextOffset']
                if other_member_token:
                    foreign_search=unpack_shared(other_member_token,scoped(first[0],'get_more_search_results',{
                        'sessionId':stream_search,'offset':search_offset,'ackOffset':search_offset,'length':1,
                    },other_member_token))
                    check('other OAuth client cannot continue shared streaming search',foreign_search.get('isError',False))
                next_page={}
                def next_search_ready():
                    next_page.update(search_page(first[0],stream_search,search_offset))
                    return next_page.get('nextOffset',0)>search_offset
                await_condition(next_search_ready,seconds=10)
                check('exact shared family acknowledges and continues native streaming search',
                    next_page['streaming'] is True and next_page['nextOffset']>search_offset)
                search_offset=next_page['nextOffset']
                cross_cursor=unpack_shared(Btoken,scoped(second[0],'read_file',stream_args|{'cursor':first_cursor}))
                cross_search=unpack_shared(Btoken,scoped(second[0],'get_more_search_results',{
                    'sessionId':stream_search,'offset':search_offset,'ackOffset':search_offset,'length':1,
                }))
                check('different shared space cannot consume native cursor or streaming search continuation',
                    cross_cursor.get('isError',False) and cross_search.get('isError',False))
                sibling_stream=good(second[0],'read_file',stream_args)['structuredContent']
                sibling_cursor=sibling_stream['nextCursor']
                assert sibling_cursor and sibling_cursor!=first_cursor
                # Remove first membership during a real foreground invocation.
                # This path is synthetic and only writes a disposable marker.
                from concurrent.futures import ThreadPoolExecutor
                import shlex
                entry=ar/'shared-revoke-running'
                command='printf ready > '+shlex.quote(str(entry))+'; sleep 30'
                with ThreadPoolExecutor(max_workers=1) as pool:
                    running=pool.submit(scoped,first[0],'start_process',{'command':command,'timeout_ms':6000})
                    await_condition(entry.exists,seconds=6)
                    assert req(first[1]+'/remove',obj={'account_id':first[4]},headers=Aheaders)[0]==200
                    withdrawn=unpack_shared(Btoken,running.result(timeout=12))
                    check('exact in-flight shared revocation withholds foreground reply',withdrawn.get('isError',False))
                await_condition(lambda:not alive(first_pid),seconds=10)
                check('member removal stops first space background process without sibling impact',
                    not alive(first_pid) and alive(second_pid) and second_pid in owned_pids(second[0]))

                revoked_cursor=unpack_shared(Btoken,scoped(first[0],'read_file',stream_args|{'cursor':first_cursor}))
                revoked_search=unpack_shared(Btoken,scoped(first[0],'get_more_search_results',{
                    'sessionId':stream_search,'offset':search_offset,'ackOffset':search_offset,'length':1,
                }))
                sibling_next=good(second[0],'read_file',stream_args|{'cursor':sibling_cursor})['structuredContent']
                check('revoking one shared membership denies its streaming handles but preserves sibling cursor',
                    revoked_cursor.get('isError',False) and revoked_search.get('isError',False)
                    and sibling_next['byteOffset']==4096 and bool(sibling_next['nextCursor']))
                sibling_cursor=sibling_next['nextCursor']
                remaining=listing(Btoken).get(a,{})
                check('exact membership removal preserves independent shared space listing',
                    [x['id'] for x in remaining.get('shared_spaces',[])]==[second[0]])
                sibling_result=unpack_shared(Btoken,tool(Btoken,'read_file',{'deviceId':a,'path':str(ar/'proof.txt')}))
                if sa not in message(sibling_result):
                    allowed=('shared authorization revoked','shared authorization changed','shared local consent or capacity unavailable',
                        'shared transport interrupted','shared native invocation unavailable','shared device busy','shared runtime disconnected',
                        'device not found','shared authorization unavailable','shared invocation interrupted','shared audit unavailable')
                    reason=next((v for v in allowed if v in message(sibling_result)), 'unknown sanitized error')
                    print('Shared sibling call failure:',reason,'isError:',bool(sibling_result.get('isError')))
                check('exact membership removal preserves independent shared space invocation',
                    not sibling_result.get('isError',False) and sa in message(sibling_result))
                assert req(first[1]+'/audit',headers=Bheaders)[0]==404
                check('browser removed member immediately loses first space while sibling remains visible',
                    req('/shared-spaces/'+first[0]+'/devices',headers=Bheaders)[0]==404
                    and [x['device_id'] for x in browser_share_devices(second[0])]==[a])
                # Owner retracts the remaining share; new access denied immediately.
                assert req(second[2]+'/cancel',obj={'device_id':a,'share_epoch':second[3]},headers=Aheaders)[0]==200
                check('browser device withdrawal immediately removes member metadata',browser_share_devices(second[0])==[])
                check('shared device withdrawal removes access without affecting owner or member own device',
                    a not in listing(Btoken) and b in listing(Btoken) and a in listing(A2) and
                    tool(Btoken,'read_file',{'deviceId':a,'path':str(ar/'proof.txt')}).get('isError',False) and
                    sa in message(complete(A2,tool(A2,'read_file',{'deviceId':a,'path':str(ar/'proof.txt')}))))
                if memory_fixture:
                    check('shared revocation denies new MCP memory reads even with retained notes',memory(Btoken,a) is None and memory(Btoken,a,space=second[0]) is None)
                    retained=req('/device-memory/'+a,headers=Bheaders)
                    check('former member may manage only their own retained note in browser',retained[0]==200 and 'private-member-fixture' in str(retained[1]) and 'private-owner-fixture' not in str(retained[1]))
                    st,_,_=req('/device-memory/'+a+'/delete',obj={'settings_revision':retained[1]['settings']['revision'],'revision':retained[1]['revision'],'clear':True},headers=Bheaders)
                    assert st==200 and not req('/device-memory/'+a,headers=Bheaders)[1]['entries']
                check('device-share withdrawal denies remaining streaming continuation',
                    unpack_shared(Btoken,scoped(second[0],'read_file',stream_args|{'cursor':sibling_cursor})).get('isError',False))
                def revoked_local():
                    try:
                        saved=json.loads((ar/'installed'/'shared-space-receipts.json').read_text())
                        return all(row['consent']['share_epoch']!=second[3] for row in saved['receipts'])
                    except (FileNotFoundError,ValueError):return False
                await_condition(revoked_local)
                check('exact browser withdrawal reaches protected native receipt store',revoked_local())
                await_condition(lambda:not alive(second_pid),seconds=10)
                check('space withdrawal cancels exact remaining background handle',not alive(second_pid))
                # Old native receipt cannot approve a newly requested epoch.
                st,new,_=req(second[2],obj={'device_id':a},headers=Aheaders);assert st==200 and new['share_epoch']!=second[3]
                confirm_local(ar,second[0],new['share_epoch'])
                check('new share epoch gets a distinct native receipt without local approval',revoked_local())
                assert req(second[2]+'/cancel',obj={'device_id':a,'share_epoch':new['share_epoch']},headers=Aheaders)[0]==200
                # Native owner may also revoke an already approved exact
                # space from the installed local CLI, including while offline.
                def local_revoke(space):
                    import pty
                    prefix=ar/'installed'
                    master,slave=pty.openpty()
                    proc=subprocess.Popen([str(prefix/'agent'),'share','revoke'],stdin=slave,stdout=slave,stderr=slave,
                        env={**env,'LC_ALL':'C','LANG':'C'},close_fds=True)
                    os.close(slave)
                    def read_until(needle):
                        buf=b'';deadline=time.monotonic()+8
                        while needle not in buf:
                            ready,_,_=select.select([master],[],[],max(0,deadline-time.monotonic()))
                            assert ready and proc.poll() is None
                            buf+=os.read(master,4096)
                            assert len(buf)<16000
                        return buf
                    try:
                        menu=read_until(b'Select a share to revoke')
                        rows=re.findall(rb'^([0-9]+)\. [^\r\n]+ \('+space.encode()+rb'\)\r?$',menu,re.MULTILINE)
                        assert len(rows)==1
                        os.write(master,rows[0]+b'\n')
                        read_until(b'Type yes to revoke')
                        os.write(master,b'yes\n')
                        assert proc.wait(timeout=8)==0
                    finally:
                        if proc.poll() is None:proc.terminate();proc.wait(timeout=5)
                        os.close(master)
                def local_pending(epoch):
                    try:
                        rows=json.loads((ar/'installed'/'shared-space-withdrawals.json').read_text())['withdrawals']
                        return next((row['pending'] for row in rows if row['receipt']['consent']['share_epoch']==epoch),None)
                    except (FileNotFoundError,ValueError,KeyError):return None
                fresh_fixture_access(False)
                third=create_share('Synthetic local withdrawal online')
                confirm_local(ar,third[0],third[3])
                await_condition(lambda:a in listing(Btoken))
                third_pid=good(third[0],'start_process',{'command':'cat','timeout_ms':100})['structuredContent']['pid']
                local_revoke(third[0])
                await_condition(lambda:not alive(third_pid),seconds=5)
                await_condition(lambda:a not in listing(Btoken))
                await_condition(lambda:local_pending(third[3]) is False)
                check('local native owner withdrawal cancels exact member process, Cloud ACKs durable receipt and personal devices remain',
                    not alive(third_pid) and a in listing(A2) and b in listing(Btoken) and a not in listing(Btoken) and local_pending(third[3]) is False)
                fourth=create_share('Synthetic local withdrawal offline')
                confirm_local(ar,fourth[0],fourth[3])
                await_condition(lambda:a in listing(Btoken))
                ap.terminate();ap.wait(timeout=10)
                await_condition(lambda:a not in listing(Btoken))
                offline=browser_share_devices(fourth[0])
                check('durable approved browser row after disconnect explicitly reports unconfirmed connection',
                    len(offline)==1 and offline[0]['device_id']==a and offline[0]['state']=='approved' and offline[0]['connection']=='unknown')
                local_revoke(fourth[0])
                check('offline exact native withdrawal is durable and pending Cloud sync',local_pending(fourth[3]) is True)
                # The local authorization tombstone is restored before shared
                # admissions; the same paired owner process reconnects.
                prefix=ar/'installed'
                ap=subprocess.Popen([str(prefix/'agent'),'remote','--run-os-user','--prefix',str(prefix)],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                processes.append(ap)
                wait_ready(Aheaders,a)
                await_condition(lambda:local_pending(fourth[3]) is False)
                check('browser metadata removed after offline local withdrawal acknowledgement',browser_share_devices(fourth[0])==[])
                check('same device reconnect acknowledges offline shared withdrawal without restoring member access',
                    a in listing(A2) and a not in listing(Btoken) and local_pending(fourth[3]) is False)
                assert req('/device-groups/delete',obj={'group_id':private_group['id']},headers=Aheaders)[0]==200
            # Group metadata must not change the actual native identity or MCP scope.
            def gp(action,payload,headers=Aheaders):return req('/device-groups/'+action,obj=payload,headers=headers)[:2]
            def gs(headers=Aheaders):
                st,data,_=req('/device-groups',headers=headers);assert st==200;return data
            assert gs()=={'groups':[],'memberships':[]} and gs(Bheaders)==gs()
            assert req('/device-groups',headers={'Authorization':'Bearer '+A2})[0]==401
            assert gp('create',{'name':'Office'},headers={'Cookie':A,'Origin':issuer})[0] in (401,403)
            assert gp('create',{'name':'  '})[0]==400
            st,g=gp('create',{'name':'  研发 HOME  '});assert st==200 and g['name']=='研发 HOME'
            gid=g['id']
            assert gp('create',{'name':'研发 home'})[0]==409
            st,bg=gp('create',{'name':'研发 home'},Bheaders);assert st==200 and bg['id']!=gid
            bid=bg['id']
            check('group names scoped to verified account and CSRF',gs()['groups']==[g] and gs(Bheaders)['groups']==[bg])
            assert gp('rename',{'group_id':gid,'name':'foreign'},Bheaders)==gp('rename',{'group_id':str(uuid.uuid4()),'name':'foreign'},Bheaders)
            assert gp('delete',{'group_id':gid},Bheaders)[0]==404
            assert gp('assign',{'device_id':a,'group_id':bid})[0]==404
            assert gp('assign',{'device_id':b,'group_id':gid})[0]==404
            assert gp('assign',{'device_id':a,'group_id':None},Bheaders)[0]==404
            check('cross-account group and device assignment rejected',gs()['memberships']==[] and gs(Bheaders)['memberships']==[])
            assert gp('assign',{'device_id':a,'group_id':gid})==(200,{'assigned':True})
            assert gs()['memberships']==[{'device_id':a,'group_id':gid}]
            assert gp('rename',{'group_id':gid,'name':'工作设备'})==(200,{'id':gid,'name':'工作设备'})
            st,g2=gp('create',{'name':'Home'});assert st==200
            assert gp('rename',{'group_id':gid,'name':'home'})[0]==409
            assert gp('assign',{'device_id':a,'group_id':g2['id']})[0]==200
            assert gs()['memberships']==[{'device_id':a,'group_id':g2['id']}]
            assert gp('assign',{'device_id':a,'group_id':None})[0]==200 and gs()['memberships']==[]
            assert gp('assign',{'device_id':a,'group_id':gid})[0]==200
            assert gp('delete',{'group_id':gid})==(200,{'deleted':True})
            check('delete group ungroups without changing actual pairing or rights',gs()['memberships']==[] and a in listing(A2) and sa in message(complete(A2,tool(A2,'read_file',{'deviceId':a,'path':str(ar/'proof.txt')}))) and launch_before==(ar/'installed'/'launch.json').read_bytes() and pair_before==(ar/'installed'/'os-user-pair.json').read_bytes() and ap.poll() is None)
            assert gp('delete',{'group_id':g2['id']})[0]==200
            assert gp('assign',{'device_id':b,'group_id':bid},Bheaders)[0]==200
            # Actual owned one-second process crosses the fixed 500ms relay
            # boundary; result id is real, not fabricated or guessed.
            late=tool(A2,'start_process',{'deviceId':a,'command':'sleep 1','timeout_ms':2000})
            cid=(late.get('structuredContent') or {}).get('call_id')
            check('actual owned process produces deferred call identifier',bool(cid))
            missing=tool(Btoken,'get_tool_result',{'call_id':str(uuid.uuid4())})
            foreign=tool(Btoken,'get_tool_result',{'call_id':cid})
            check('foreign live deferred result exact unknown',foreign.get('isError') is True and message(foreign)==message(missing))
            done=complete(A2,late)
            check('actual same-owner deferred result completes',not done.get('isError',False))
            foreign=tool(Btoken,'get_tool_result',{'call_id':cid})
            check('foreign completed retained result exact unknown',foreign.get('isError') is True and message(foreign)==message(missing))
            check('deferred call list is account-scoped',cid in message(tool(A2,'list_remote_tool_calls')) and cid not in message(tool(Btoken,'list_remote_tool_calls')))
            case=tool(A2,'search_remote_support',{'query':'native device offline','kind':'problem'})['structuredContent']['support_case_id']
            foreign=tool(Btoken,'search_remote_support',{'query':'native device offline','kind':'problem','support_case_id':case})
            missing=tool(Btoken,'search_remote_support',{'query':'native device offline','kind':'problem','support_case_id':str(uuid.uuid4())})
            check('foreign support case exact unknown and original owner still allowed',foreign.get('isError') is True and message(foreign)==message(missing) and not tool(A2,'search_remote_support',{'query':'native device offline','kind':'problem','support_case_id':case}).get('isError',False))
            for owner,foreign,own,other in [(Aheaders,Bheaders,a,b),(Bheaders,Aheaders,b,a)]:
                for path in ('/device/disconnect','/device/revoke'):
                    f=req(path,obj={'device_id':own},headers=foreign)[:2]
                    check('foreign management action indistinguishable from unknown',f[0]==404 and f==req(path,obj={'device_id':str(uuid.uuid4())},headers=foreign)[:2])
                st,rows,_=req('/audit',headers=owner)
                account_key='A' if owner==Aheaders else 'B'
                other_key='B' if account_key=='A' else 'A'
                # Every expected historical row belongs to an independently
                # paired synthetic device whose exact immutable owner was
                # checked by create(); never derive allowlists from audit output.
                allowed={None}|{did for exact_owner,did in devices if exact_owner==owner}|prior_audit_devices[account_key]
                denied={did for exact_owner,did in devices if exact_owner==foreign}|prior_audit_devices[other_key]
                assert allowed.isdisjoint(denied)
                check('durable browser audit contains only own device',st==200 and isinstance(rows,list) and all(row.get('device') in allowed and row.get('device') not in denied for row in rows) and any(row.get('device')==own for row in rows))
            # Explicit owner-only revoke terminates actual A session, never B
            # despite the identical selected OAuth client ID.
            assert req('/device/revoke',obj={'device_id':a},headers=Aheaders)[0]==200
            ap.wait(timeout=15)
            check('exact revoked A runtime stops and disappears; B unaffected',a not in listing(A2) and b in listing(Btoken) and bp.poll() is None and sb in message(complete(Btoken,tool(Btoken,'read_file',{'path':str(br/'proof.txt')}))))
            check('revoked device cannot expose retained deferred result',tool(A2,'get_tool_result',{'call_id':cid}).get('isError') is True and cid not in message(tool(A2,'list_remote_tool_calls')))
            assert req('/device/revoke',obj={'device_id':b},headers=Bheaders)[0]==200
            bp.wait(timeout=15)
            check('both actual revoked runtimes stop',not listing(A2) and not listing(Btoken))
            check('revoked device excluded from grouping',gs(Bheaders)['memberships']==[] and gp('assign',{'device_id':b,'group_id':bid},Bheaders)[0]==404)
            assert gp('delete',{'group_id':bid},Bheaders)[0]==200
        finally:
            for owner,id in devices:
                req('/device/revoke',obj={'device_id':id},headers=owner)
            for p in processes:
                if p.poll() is None:
                    p.terminate()
                    p.wait(timeout=15)
