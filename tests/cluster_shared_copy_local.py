"""Local real-TLS/NATS/PostgreSQL cross-node copy fixture without Unix control.
The two native Agent routes are independently proven by exact PG node IDs.
"""
import hashlib,json,os,pathlib,re,select,subprocess,time,uuid,urllib.parse

def execute(req,peer_req,issuer,ca,ah,bh,owner,member,email,rpc,check,gateway,root,device,env,binary,stop,member_sibling=None,http_connections=None,new_http_family=None,renew_tokens=None,cloud_memory=None,inspect_access=None):
    assert os.environ.get('AIC_TEST_CLUSTER_LOCAL_COPY')=='1' and issuer.startswith('https://localhost:')
    pg=urllib.parse.urlsplit(os.environ["AIC_TEST_CLUSTER_PG_URL"])
    assert pg.hostname in ("127.0.0.1","localhost") and pg.path=="/aic_cluster_http"
    pg_env={**os.environ,"PGPASSWORD":urllib.parse.unquote(pg.password)}
    def query(sql):
        return subprocess.check_output(["psql","-X","-q","-At","-h",pg.hostname,"-p",str(pg.port),"-U",pg.username,"-d","aic_cluster_http","-c",sql],env=pg_env,text=True,timeout=10).strip()
    def node(id):
        uuid.UUID(id)
        return query("SELECT node_id FROM aic_cluster.device_routes WHERE device_id='"+id+"' AND ready AND expires_at>clock_timestamp()")
    def route_snapshot(space,a,b,member_account):
        for value in (space,a,b,member_account):uuid.UUID(value)
        output={}
        for label,device_id in (("source",a),("destination",b)):
            route=query("SELECT node_id||':'||generation||':'||fence||':'||ready FROM aic_cluster.device_routes WHERE device_id='"+device_id+"' AND expires_at>clock_timestamp()")
            receipt=query("SELECT EXISTS(SELECT 1 FROM aic_auth.shared_space_members m JOIN aic_auth.shared_space_device_requests r ON r.space_id=m.space_id AND r.revoked IS NULL JOIN aic_auth.shared_space_device_consents c ON c.share_epoch=r.share_epoch WHERE m.space_id='"+space+"' AND m.account_id='"+member_account+"' AND r.device_id='"+device_id+"')")
            output[label]={"route":route,"durable_exact_receipt_and_member":receipt=="t"}
        return output
    def count(n):
        uuid.UUID(n)
        return int(query("SELECT count(*) FROM aic_cluster.device_routes WHERE node_id='"+n+"' AND ready AND expires_at>clock_timestamp()"))
    def wait(test):
        deadline=time.monotonic()+25
        while time.monotonic()<deadline:
            if test():return
            time.sleep(.15)
        raise AssertionError("real local cross-copy native route unavailable")
    second=root/"second-local-native";second.mkdir(mode=0o700)
    prefix=second/"installed";pair=agent=None
    try:
        sha=hashlib.sha256(binary.read_bytes()).hexdigest()
        install=subprocess.run([str(binary),"install","--prefix",str(prefix),"--sha256",sha,"--relay",issuer,"--root",str(second),"--name","cluster-local-copy-peer","--access-mode","os-user","--confirm-os-user-access","--allow-remote-https"],env=env,capture_output=True,timeout=30)
        assert install.returncode==0
        exe=prefix/"agent"
        pair=subprocess.Popen([str(exe),"remote","--pair-os-user","--prefix",str(prefix)],env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0)
        buf=b"";deadline=time.monotonic()+30
        while time.monotonic()<deadline:
            readable,_,_=select.select([pair.stdout],[],[],max(0,deadline-time.monotonic()))
            assert readable and pair.poll() is None
            buf+=os.read(pair.stdout.fileno(),4096)
            codes=re.findall(rb"^Pairing code: ([A-F0-9]{12})\r?$",buf,re.MULTILINE)
            if codes:break
        assert len(codes)==1
        code=codes[0].decode()
        assert req("/device/verify",obj={"user_code":code},headers=ah)[0]==200
        assert peer_req("/device/approve",obj={"user_code":code},headers=ah)[0]==200
        pair.communicate(timeout=20);assert pair.returncode==0
        second_id=json.loads((prefix/"os-user-pair.json").read_text())["device_id"]
        gateway.admin_state("a","drain")
        try:
            native_log=(second/"native-agent.log").open("wb")
            agent=subprocess.Popen([str(exe),"remote","--run-os-user","--prefix",str(prefix)],env=env,stdout=native_log,stderr=subprocess.STDOUT)
            wait(lambda:bool(node(second_id)))
        finally:gateway.admin_state("a","ready")
        a_node,b_node=node(device),node(second_id)
        check("two actual WSS native routes have different durable Cloud node UUIDs",bool(a_node and b_node and a_node!=b_node))
        from cluster_shared_copy_matrix import execute as shared_copy
        shared_copy(req,peer_req,issuer,ca,ah,bh,owner,member,email,rpc,check,
            lambda op:{"connections":count(a_node)},lambda op:{"connections":count(b_node)},gateway,
            root,device,root,second_id,second,stop,route_snapshot=route_snapshot,
            member_sibling=member_sibling,http_connections=http_connections,new_http_family=new_http_family,renew_tokens=renew_tokens,cloud_memory=cloud_memory,inspect_access=inspect_access)
    except BaseException:
        # Native fixture logs only; no protocol payload or account secret dump.
        for label,log in (("source",root/"native-agent.log"),("destination",second/"native-agent.log")):
            if log.exists():
                text=log.read_text(errors="replace").lower()
                categories=("connection closed","transport","websocket","runtime authorization refused","shared","cancel","status","failed","error")
                print("Synthetic native diagnostic",label,{c:text.count(c) for c in categories},flush=True)
                if os.environ.get("AIC_TEST_SHARED_CLUSTER_TRACE")=="1":
                    lines=[line for line in log.read_text(errors="replace").splitlines()
                           if re.fullmatch(r"AIC_SYNTHETIC_NATIVE_(?:TRANSFER|RUNTIME) [A-Za-z0-9_.= :/()\-]{1,280}",line)]
                    for line in lines[-20:]: print("Synthetic native class",label,line,flush=True)

        print("Synthetic exact route presence",bool(node(device)),bool(node(second_id)),flush=True)
        print("Synthetic runtime audit counts",query("SELECT tool,outcome,count(*) FROM aic_auth.shared_space_runtime_audit GROUP BY tool,outcome ORDER BY tool,outcome"),flush=True)
        raise
    finally:
        for p in (agent,pair):
            if p is not None and p.poll() is None:stop(p)
