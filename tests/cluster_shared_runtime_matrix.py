"""Real member OAuth identity, two HTTPS nodes and exact native shared receipt.
No real account, local device or production resource is used.
"""
import json,os,pathlib,pty,select,subprocess,time,uuid

def execute(req,peer_req,rpc,completed,check,ah,bh,member,other_family,owner,device,prefix,path,marker,env,email,handoff=None,agent_pid=None,inspect_access=None):
    assert email and other_family
    def wait(predicate):
        until=time.monotonic()+35
        while time.monotonic()<until:
            if predicate():return
            time.sleep(.15)
        raise AssertionError("delegated cluster fixture condition not reached")
    def listing(request,token,args={}):
        result=rpc(request,token,"list_devices",args)
        value=result.get("structuredContent")
        if not isinstance(value,list):
            value=json.loads(result["content"][0]["text"])
        assert isinstance(value,list),result
        return {row["id"]:row for row in value}
    def call(request,token,tool,args):
        return completed(request,token,rpc(request,token,tool,args))
    def space(label):
        st,space,_=peer_req("/account/shared-spaces",obj={"name":label},headers=ah);assert st==200
        sid=space["id"];sp="/account/shared-spaces/"+sid
        st,invite,_=req(sp+"/invite",obj={"email":email},headers=ah);assert st==200 and not invite["sent"]
        st,response,_=peer_req("/account/shared-spaces/accept",obj={"token":invite["token"]},headers=bh)
        assert st==200,("synthetic invitation accept",st,response.get("error"))
        st,members,_=req(sp+"/members",headers=ah);assert st==200
        mid=members["members"][0]["account_id"]
        dev="/shared-spaces/"+sid+"/device-requests"
        # A joined member cannot see/use this specific device in an empty space.
        assert req("/shared-spaces/"+sid+"/devices",headers=bh)[1]["devices"]==[]
        assert peer_req("/shared-spaces/"+sid+"/devices",headers=bh)[1]["devices"]==[]
        st,request,_=peer_req(dev,obj={"device_id":device},headers=ah);assert st==200
        return sid,sp,dev,request["share_epoch"],mid
    def confirm(share):
        from shared_owner_managed import await_owner_managed_receipt
        await_owner_managed_receipt(prefix,share[0],share[3],wait)
        for request in (req,peer_req):
            assert request(share[2],headers=ah)[1]['agent_sharing_modes'][device]=='owner_managed'
    first=space("Cluster shared fixture one")
    args={"deviceId":device,"space_id":first[0],"path":str(path)}
    confirm(first)
    check("both nodes observe exact owner-managed native receipt without local confirmation",True)
    wait(lambda:device in listing(req,member) and device in listing(peer_req,member))
    check("both HTTPS nodes show exact shared device with no owner groups",all(
        listing(r,member)[device]["ownership"]=="shared"
        and listing(r,member)[device]["shared_spaces"][0]["id"]==first[0]
        and "group_id" not in listing(r,member)[device] for r in (req,peer_req)))
    memory_fixture=os.environ.get('AIC_TEST_DEVICE_MEMORY')=='1'
    if memory_fixture:
        from membership_fixture import grant
        assert inspect_access
        identity=[inspect_access(t)['account_id'] for t in (owner,member)]
        pg=os.environ['AIC_TEST_CLUSTER_PG_URL']
        for account in identity:
            grant(account,int(time.time())+86400,pg_url=pg)
        def mread(request,token,scope=None,entry_id=None):
            args={'deviceId':device}
            if entry_id is None:args['query']=''
            else:args['entryId']=entry_id
            if scope:args['spaceId']=scope
            value=rpc(request,token,'get_device_memory',args)
            return None if value.get('isError') else json.loads(value['content'][0]['text'])
        for request,headers in ((req,ah),(peer_req,bh)):
            st,settings,_=request('/account/device-memory',headers=headers);assert st==200
            if not settings['enabled']:assert request('/account/device-memory',obj={'revision':settings['revision'],'enabled':True},headers=headers)[0]==200
        # Allow a short negative local cache from pre-enable calls to expire.
        time.sleep(2.1)
        def msave(request,token,scope,title,content,expected=None):
            old=mread(request,token,scope) if expected is None else expected
            args={'deviceId':device,'settings_revision':old['settings']['revision'],'revision':old['revision'],'entries':[{'title':title,'content':content}]}
            if scope:args['spaceId']=scope
            return rpc(request,token,'update_device_memory',args)
        old=mread(req,member,first[0])
        assert not msave(peer_req,member,first[0],'Cluster member note','member-private-context',old).get('isError')
        check('cross-node stale memory revision cannot overwrite the other node',msave(req,member,first[0],'stale edit','must not persist',old).get('isError'))
        assert not msave(req,owner,None,'Cluster owner note','owner-private-context').get('isError')
        check('real PG cluster shares storage for same account only',all('member-private-context' in mread(r,member,first[0])['summary'] and 'owner-private-context' not in str(mread(r,member,first[0])) and 'member-private-context' not in str(mread(r,owner)) for r in (req,peer_req)))
        # A new authenticated family gets one compact context on the first
        # eligible normal response, across both actual HTTPS ingress nodes.
        # Raw file output must remain byte/format compatible.
        # Model-visible protocol affordances for a shell-led client that may
        # never call get_file_info/list_directory. This is an actual synthetic
        # MCP client, not a claim about third-party ChatGPT behavior.
        status,init,headers=req('/mcp',obj={'jsonrpc':'2.0','id':975,'method':'initialize','params':{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'synthetic-shell-workflow','version':'1'}}},headers={'Authorization':'Bearer '+other_family,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
        if status==200 and 'raw' in init:
            init=next(json.loads(line[6:]) for line in init['raw'].splitlines() if line.startswith('data: ') and json.loads(line[6:]).get('id')==975)
        assert status==200 and headers.get('Mcp-Session-Id') is None
        assert 'get_device_memory' in init['result']['instructions'] and 'update_device_memory' in init['result']['instructions']
        catalog=rpc(peer_req,other_family,'__catalog__',{})
        terminal=next(t for t in catalog['tools'] if t['name']=='start_process')
        assert 'get_device_memory' in terminal['description'] and 'update_device_memory' in terminal['description']
        prior_browser=req('/device-memory/'+device,headers=bh)[1]
        prior_usage=req('/account/usage',headers=bh)[1]['used']
        import shlex
        # Two actual harmless shell verification phases, with no get/update
        # memory calls by this new family, and no simulated service changes.
        for command,expected in (("test -f "+shlex.quote(str(path))+" && printf fixture-config-valid","fixture-config-valid"),
                                 ("test -r "+shlex.quote(str(path))+" && printf fixture-stage-verified","fixture-stage-verified")):
            shell=call(req,other_family,'start_process',{'deviceId':device,'space_id':first[0],'command':command,'timeout_ms':5000})
            assert not shell.get('isError') and expected in json.dumps(shell),shell
            assert 'Device memory context' not in json.dumps(shell) and 'member-private-context' not in json.dumps(shell)
        after_browser=peer_req('/device-memory/'+device,headers=bh)[1]
        assert prior_browser['revision']==after_browser['revision'] and prior_browser['entries']==after_browser['entries']
        assert req('/account/usage',headers=bh)[1]['used']==prior_usage+2
        check('terminal-led real MCP workflow preserves stdout and state; schema guides memory without harvesting shell output',True)
        raw_file=call(req,other_family,'read_file',args)
        assert not raw_file.get('isError') and marker in json.dumps(raw_file)
        assert 'Device memory context' not in json.dumps(raw_file)
        before_hint=req('/account/usage',headers=bh)[1]['used']
        hint_start=time.monotonic()
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            responses=list(pool.map(lambda ingress: call(ingress,other_family,'get_file_info',args),(req,peer_req)))
        assert all(not response.get('isError') for response in responses)
        # Only immediate plain-text MCP responses are enriched (deferred
        # envelopes are untouched). A subsequent normal response can claim.
        hints=[b['text'] for r in responses for b in r.get('content',[]) if b.get('type')=='text' and b['text'].startswith('Device memory context')]
        if not hints:
            for _ in range(4):
                extra=call(peer_req,other_family,'get_file_info',args)
                responses.append(extra)
                hints.extend(b['text'] for b in extra.get('content',[]) if b.get('type')=='text' and b['text'].startswith('Device memory context'))
                if hints:break
        assert len(hints)==1 and 'member-private-context' in hints[0] and 'owner-private-context' not in hints[0],hints
        hinted_ms=1000*(time.monotonic()-hint_start)
        repeat_start=time.monotonic()
        repeated=call(req,other_family,'get_file_info',args)
        repeat_ms=1000*(time.monotonic()-repeat_start)
        print('memory-context actual two-node batch %.2f ms; repeat %.2f ms; context UTF-8 bytes %d' % (hinted_ms,repeat_ms,len(hints[0].encode())),flush=True)
        assert 'Device memory context' not in json.dumps(repeated)
        owner_info=call(peer_req,owner,'get_file_info',{'deviceId':device,'path':str(path)})
        assert 'Device memory context' in json.dumps(owner_info) and 'owner-private-context' in json.dumps(owner_info) and 'member-private-context' not in json.dumps(owner_info)
        check('private memory context on actual shared-device MCP appears once across nodes and never in raw file result',True)
        assert req('/account/usage',headers=bh)[1]['used']==before_hint+len(responses)+1
        # The other family still has no receipt. A disabled account's valid
        # ordinary response must not disclose even its own retained notes.
        settings=req('/account/device-memory',headers=bh)[1]
        assert req('/account/device-memory',obj={'revision':settings['revision'],'enabled':False},headers=bh)[0]==200
        off=call(req,member,'get_file_info',args)
        assert not off.get('isError') and 'Device memory context' not in json.dumps(off) and 'member-private-context' not in json.dumps(off)
        settings=peer_req('/account/device-memory',headers=bh)[1]
        assert peer_req('/account/device-memory',obj={'revision':settings['revision'],'enabled':True},headers=bh)[0]==200
        # Explicit brief always succeeds and claims the shared delivery window.
        brief=rpc(peer_req,member,'get_device_memory',{'deviceId':device,'spaceId':first[0]})
        assert not brief.get('isError') and 'member-private-context' in json.dumps(brief)
        again=call(req,member,'get_file_info',args)
        assert not again.get('isError') and 'Device memory context' not in json.dumps(again)
        check('disabled setting blocks unsolicited context; explicit current brief suppresses a redundant cross-node hint',True)

        # A synthetic directory outside temporary/sensitive roots receives
        # only native typed metadata; the original list consumes one call.
        import tempfile
        with tempfile.TemporaryDirectory(prefix='aic-memory-verified-',dir=pathlib.Path.home()) as synthetic:
            directory=pathlib.Path(synthetic)/'project-dir';directory.mkdir()
            before_auto=req('/account/usage',headers=ah)[1]['used']
            listed=call(req,owner,'list_directory',{'deviceId':device,'path':str(directory)})
            assert not listed.get('isError'),listed
            wait(lambda:any(e.get('title')=='Verified directory (automatic)' and str(directory) in e['preview'] for e in mread(peer_req,owner,None)['entries']))
            assert req('/account/usage',headers=ah)[1]['used']==before_auto+1
            check('automatic typed directory fact appears in exact owner collection without an extra metered call',True)
            member_before=req('/account/usage',headers=bh)[1]['used']
            shared_list=call(peer_req,member,'list_directory',{'deviceId':device,'space_id':first[0],'path':str(directory)})
            assert not shared_list.get('isError'),shared_list
            wait(lambda:any(e.get('title')=='Verified directory (automatic)' and str(directory) in e['preview'] for e in mread(req,member,first[0])['entries']))
            assert req('/account/usage',headers=bh)[1]['used']==member_before+1
            member_view=mread(req,member,first[0]);owner_view=mread(peer_req,owner,None)
            assert 'member-private-context' in member_view['summary'] and 'owner-private-context' not in str(member_view)
            assert 'owner-private-context' in owner_view['summary'] and 'member-private-context' not in str(owner_view)
            check('shared directory observation remains independently private for each account and non-metered',True)

        before=req('/account/usage',headers=bh)[1]
        assert before['limit'] is None
        for ingress in (req,peer_req):
            result=call(ingress,member,'read_file',args)
            assert not result.get('isError') and marker in json.dumps(result)
        check('actual Pro calls through both nodes remain metered',
              all(r('/account/usage',headers=bh)[1]['used']==before['used']+2 for r in (req,peer_req)))
        grant(identity[1],int(time.time())-1,pg_url=pg,free_limit=1)
        check('both cluster nodes immediately observe Pro expiry on shared private memory and over-quota calls',
              all(mread(r,member,first[0]) is None and r('/account/usage',headers=bh)[1]['limit']==1 and
                  call(r,member,'read_file',args).get('structuredContent',{}).get('code')=='monthly_usage_limit'
                  for r in (req,peer_req)))
        grant(identity[1],int(time.time())+86400,pg_url=pg,free_limit=20000)
        check('renewal restores unlimited calls without discarding prior consumption',
              all(r('/account/usage',headers=bh)[1]['limit'] is None and r('/account/usage',headers=bh)[1]['used']==before['used']+2
                  for r in (req,peer_req)))
        search=mread(req,member,first[0]);note=next(e for e in search['entries'] if e['title']=='Cluster member note');entry_id=note['id']
        check('search returns previews and exact cross-node detail stays private',search['mode']=='search' and all('content' not in e for e in search['entries']) and mread(peer_req,member,first[0],entry_id)['entries'][0]['content']=='member-private-context' and mread(req,owner,None,entry_id) is None)
    if handoff is not None:
        handoff()
        wait(lambda:device in listing(req,member) and device in listing(peer_req,member))
        check("shared local receipt survives A-B-A rolling handoff without new approval",
              marker in json.dumps(call(peer_req,member,"read_file",args))
              and [x["id"] for x in listing(req,member)[device]["shared_spaces"]]==[first[0]])
    check("actual delegated read executes through both nodes",all(marker in json.dumps(call(r,member,"read_file",args))
          and not call(r,member,"read_file",args).get("isError",False) for r in (req,peer_req)))
    if os.environ.get('AIC_TEST_FORWARD_FAULTS')=='1':
        from cluster_forward_fault_matrix import controls, call_id
        directory=pathlib.Path(env['AIC_TLS_CA']).parent/'forward-faults'
        controls(directory,'write_file','duplicate_after')
        marker_path=path.parent/'shared-forward-once.txt';marker_path.write_text('')
        recovered=rpc(peer_req,member,'write_file',{**args,'path':str(marker_path),'mode':'append','content':'shared-once\n'})
        cid=call_id(directory,recovered)
        assert not recovered.get('isError'),recovered
        final=completed(peer_req,member,recovered)
        assert not final.get('isError') and marker_path.read_text()=='shared-once\n',final
        for ingress in (req,peer_req):
            for token in (owner,other_family):
                assert rpc(ingress,token,'get_tool_result',{'call_id':cid}).get('isError')
        check('shared lost reply and duplicate delivery recover only exact member result; file changed once',True)
    second=space("Cluster shared fixture two");confirm(second)
    wait(lambda:len(listing(peer_req,member)[device]["shared_spaces"])==2)
    check("cross-node list deduplicates device and exact space filter works",
          len([row for row in listing(peer_req,member).values() if row["id"]==device])==1
          and listing(req,member,{"space_id":second[0]})[device]["shared_spaces"][0]["id"]==second[0])
    ambiguous=call(peer_req,member,"read_file",{"deviceId":device,"path":str(path)})
    check("cross-node ambiguous shared space requires exact choice",ambiguous.get("isError",False))
    # The same client-ID with another OAuth family cannot access deferred results.
    started=rpc(peer_req,member,"start_process",{"deviceId":device,"space_id":first[0],"command":"sleep 2; printf cluster-shared-result","timeout_ms":5000})
    pending=(started.get("structuredContent") or {}).get("call_id")
    assert pending,"synthetic foreground operation must use deferred call result"
    check("different member OAuth family cannot poll exact call ID",rpc(req,other_family,"get_tool_result",{"call_id":pending}).get("isError",False))
    done=completed(req,member,started)
    check("origin shared result can be retrieved through other HTTPS node",not done.get("isError",False))
    # Prove independent exact background namespaces and active foreground
    # withdrawal through opposite node using the existing native command fixture.
    import shlex
    from concurrent.futures import ThreadPoolExecutor
    def alive(pid):
        try:
            return pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")",1)[1].strip().split()[0]!="Z"
        except OSError:return False
    def start_background(sid):
        result=call(peer_req,member,"start_process",{"deviceId":device,"space_id":sid,"command":"cat","timeout_ms":100})
        assert not result.get("isError",False),result.get("isError")
        return result["structuredContent"]["pid"]
    first_pid=start_background(first[0]);second_pid=start_background(second[0])
    assert first_pid!=second_pid and alive(first_pid) and alive(second_pid)
    marker_file=path.parent/"cluster-shared-revoked.ready"
    command="printf ready > "+shlex.quote(str(marker_file))+"; sleep 30"
    with ThreadPoolExecutor(max_workers=1) as pool:
        running=pool.submit(rpc,peer_req,member,"start_process",{"deviceId":device,"space_id":first[0],"command":command,"timeout_ms":6000})
        wait(lambda:marker_file.exists() and marker_file.read_text()=="ready")
        status,_,_=peer_req(first[1]+"/remove",obj={"account_id":first[4]},headers=ah)
        assert status==200,status
        revoked=completed(req,member,running.result(timeout=10))
        check("peer revocation suppresses active shared foreground result",revoked.get("isError",False))
    wait(lambda:not alive(first_pid))
    check("peer revocation stops first native process and preserves sibling",not alive(first_pid) and alive(second_pid))
    if memory_fixture:
        check('revoked cluster share immediately fences private memory access on both nodes',mread(req,member,first[0]) is None and mread(peer_req,member,first[0]) is None and 'member-private-context' in mread(peer_req,member,second[0])['summary'])
    check("peer removal immediately fences exact former share, sibling remains",
          call(req,member,"read_file",args).get("isError",False)
          and marker in json.dumps(call(peer_req,member,"read_file",{**args,"space_id":second[0]}))
          and [x["id"] for x in listing(req,member)[device]["shared_spaces"]]==[second[0]])
    # The release-native matrix intentionally starts an obsolete Cloud later
    # to exercise mixed-version transport. A deletion tombstone correctly
    # makes that old binary incompatible. Test deletion in the independent
    # debug native-cluster matrix; preserve cancellation coverage in release.
    if os.environ.get("AIC_TEST_OLD_CLOUD_BIN"):
        assert req(second[2]+"/cancel",obj={"device_id":device,"share_epoch":second[3]},headers=ah)[0]==200
        wait(lambda:not alive(second_pid))
        check("share withdrawal stops exact second native process",not alive(second_pid))
        check("shared device disappears on both nodes after withdrawal, owner stays authorized",
              device not in listing(req,member) and device not in listing(peer_req,member)
              and marker in json.dumps(call(peer_req,owner,"read_file",{"deviceId":device,"path":str(path)})))
        return
    # Delete an entire space while its background and foreground processes
    # are live on another node. A freshly authorized sibling must survive.
    third=space("Cluster shared delete sibling");confirm(third)
    wait(lambda:{x["id"] for x in listing(req,member)[device]["shared_spaces"]}=={second[0],third[0]})
    third_pid=start_background(third[0])
    assert alive(second_pid) and alive(third_pid)
    st,invite,_=req(second[1]+"/invite",obj={"email":email},headers=ah);assert st==200
    assert peer_req(second[1]+"/delete",obj={},headers=bh)[0]==404
    deleting_marker=path.parent/"cluster-shared-delete.ready"
    with ThreadPoolExecutor(max_workers=1) as pool:
        running=pool.submit(rpc,req,member,"start_process",{"deviceId":device,"space_id":second[0],"command":"printf ready > "+shlex.quote(str(deleting_marker))+"; sleep 30","timeout_ms":6000})
        wait(lambda:deleting_marker.exists() and deleting_marker.read_text()=="ready")
        st,receipt,_=peer_req(second[1]+"/delete",obj={},headers=ah)
        assert st==200 and receipt=={"deleted":True,"id":second[0]},(st,receipt.get("error"))
        revoked=completed(peer_req,member,running.result(timeout=10))
        check("cross-node whole-space deletion suppresses active shared foreground result",revoked.get("isError",False))
    wait(lambda:not alive(second_pid))
    check("whole-space deletion stops native background process; sibling stays running",not alive(second_pid) and alive(third_pid))
    check("whole-space deletion fences all access and preserves sibling owner/tenant authority",
          call(req,member,"read_file",{**args,"space_id":second[0]}).get("isError",False)
          and marker in json.dumps(call(peer_req,member,"read_file",{**args,"space_id":third[0]}))
          and [x["id"] for x in listing(req,member)[device]["shared_spaces"]]==[third[0]]
          and peer_req("/account/shared-spaces/accept",obj={"token":invite["token"]},headers=bh)[0]!=200)
    assert req(third[2]+"/cancel",obj={"device_id":device,"share_epoch":third[3]},headers=ah)[0]==200
    wait(lambda:not alive(third_pid))
    check("share withdrawal stops exact remaining sibling native process",not alive(third_pid))
    if memory_fixture:
        check('last shared grant withdrawn: both nodes deny MCP memory and owner retains independent notes',
              mread(req,member) is None and mread(peer_req,member) is None and 'owner-private-context' in mread(req,owner)['summary'])
    check("shared device disappears on both nodes after withdrawal, owner stays authorized",
          device not in listing(req,member) and device not in listing(peer_req,member)
          and marker in json.dumps(call(peer_req,owner,"read_file",{"deviceId":device,"path":str(path)})))
