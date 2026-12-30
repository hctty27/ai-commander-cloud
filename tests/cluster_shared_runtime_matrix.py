"""Real member OAuth identity, two HTTPS nodes and exact native shared receipt.
No real account, local device or production resource is used.
"""
import json,os,pathlib,pty,select,subprocess,time,uuid

def execute(req,peer_req,rpc,completed,check,ah,bh,member,other_family,owner,device,prefix,path,marker,env,email,handoff=None,agent_pid=None):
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
        st,request,_=peer_req(dev,obj={"device_id":device},headers=ah);assert st==200
        return sid,sp,dev,request["share_epoch"],mid
    def confirm(share):
        def pending():
            try:
                raw=json.loads((prefix/"shared-space-pending.json").read_text())
                if not isinstance(raw,dict):return False
                request=raw.get("request",{})
                return request.get("space_id")==share[0] and request.get("share_epoch")==share[3] and request.get("request_id")==share[3]
            except (OSError,ValueError):return False
        wait(pending)
        m,s=pty.openpty()
        proc=subprocess.Popen([str(prefix/"agent"),"share"],stdin=s,stdout=s,stderr=s,
            env={**env,"AIC_TEST_SHARED_SPACE":"1","LC_ALL":"C","LANG":"C"},close_fds=True)
        os.close(s)
        try:
            output=b"";deadline=time.monotonic()+10
            while b"yes" not in output or share[0].encode() not in output:
                ready,_,_=select.select([m],[],[],max(0,deadline-time.monotonic()))
                assert ready and proc.poll() is None
                output+=os.read(m,4096)
                assert len(output)<16384
            os.write(m,b"yes\n")
            assert proc.wait(timeout=8)==0
        finally:
            if proc.poll() is None:proc.terminate();proc.wait(timeout=5)
            os.close(m)
    first=space("Cluster shared fixture one")
    args={"deviceId":device,"space_id":first[0],"path":str(path)}
    check("two-node member denied before local native receipt",device not in listing(req,member) and device not in listing(peer_req,member)
          and call(peer_req,member,"read_file",args).get("isError",False))
    confirm(first)
    wait(lambda:device in listing(req,member) and device in listing(peer_req,member))
    check("both HTTPS nodes show exact shared device with no owner groups",all(
        listing(r,member)[device]["ownership"]=="shared"
        and listing(r,member)[device]["shared_spaces"][0]["id"]==first[0]
        and "group_id" not in listing(r,member)[device] for r in (req,peer_req)))
    if handoff is not None:
        handoff()
        wait(lambda:device in listing(req,member) and device in listing(peer_req,member))
        check("shared local receipt survives A-B-A rolling handoff without new approval",
              marker in json.dumps(call(peer_req,member,"read_file",args))
              and [x["id"] for x in listing(req,member)[device]["shared_spaces"]]==[first[0]])
    check("actual delegated read executes through both nodes",all(marker in json.dumps(call(r,member,"read_file",args))
          and not call(r,member,"read_file",args).get("isError",False) for r in (req,peer_req)))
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
    check("peer removal immediately fences exact former share, sibling remains",
          call(req,member,"read_file",args).get("isError",False)
          and marker in json.dumps(call(peer_req,member,"read_file",{**args,"space_id":second[0]}))
          and [x["id"] for x in listing(req,member)[device]["shared_spaces"]]==[second[0]])
    assert req(second[2]+"/cancel",obj={"device_id":device,"share_epoch":second[3]},headers=ah)[0]==200
    wait(lambda:not alive(second_pid))
    check("share withdrawal stops exact second native process",not alive(second_pid))
    check("shared device disappears on both nodes after withdrawal, owner stays authorized",
          device not in listing(req,member) and device not in listing(peer_req,member)
          and marker in json.dumps(call(peer_req,owner,"read_file",{"deviceId":device,"path":str(path)})))
