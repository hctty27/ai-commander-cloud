"""Real isolated IPv4-routed public-direct proof. No Internet/default route.
All credentials, names, payloads and interfaces are disposable."""
import base64,hashlib,io,json,os,pathlib,re,secrets,select,socket,ssl,subprocess,tempfile,time,urllib.parse,uuid

def execute(req,issuer,resource,ca_cert,A,Acsrf,B,Bcsrf,A2,Btoken,check):
    assert os.geteuid()!=0 and issuer.startswith('https://localhost:') and resource==issuer+'/mcp'
    native=pathlib.Path(os.environ['AIC_PUBLIC_DIRECT_AGENT']).resolve()
    native_hash=hashlib.sha256(native.read_bytes()).hexdigest()
    ah={'Cookie':A,'Origin':issuer,'X-AIC-CSRF':Acsrf}
    bh={'Cookie':B,'Origin':issuer,'X-AIC-CSRF':Bcsrf}
    local_env={k:v for k,v in os.environ.items() if not k.startswith('AIC_')}|{'AIC_TLS_CA':str(ca_cert)}
    processes=[];devices=[]
    port=urllib.parse.urlsplit(issuer).port
    def rpc(token,method,params):
        st,b,_=req('/mcp',obj={'jsonrpc':'2.0','id':408,'method':method,'params':params},
                   headers={'Authorization':'Bearer '+token,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
        if st==200 and 'raw' in b:
            b=next(v for v in [json.loads(x[6:]) for x in b['raw'].splitlines() if x.startswith('data: ')] if v.get('id')==408)
        assert st==200 and 'result' in b
        return b['result']
    def tool(token,name,args,allow_error=False):
        r=rpc(token,'tools/call',{'name':name,'arguments':args})
        if allow_error:return r.get('isError',False)
        assert not r.get('isError',False),'isolated routed MCP tool refused'
        return json.loads(r['content'][0]['text'])
    def status(id):return tool(A2,'file_transfer_status',{'transferId':id})
    def wait_phase(id,wanted,timeout=100):
        until=time.monotonic()+timeout
        while time.monotonic()<until:
            state=status(id)
            if state['phase']==wanted:return state
            assert state['phase'] not in ('failed','cancelled','commit_uncertain','completed'),('unexpected isolated transfer phase',state['phase'],state.get('failure'))
            time.sleep(.04)
        raise AssertionError('isolated transfer phase timeout')
    def command(namespace,arguments):
        if namespace is None:return list(map(str,arguments))
        assert namespace in ('aic-pd-src','aic-pd-dst','aic-pd-fallback')
        return ['sudo','-n','ip','netns','exec',namespace,'sudo','-n','-u','#'+str(os.geteuid()),'--','env','AIC_TLS_CA='+str(ca_cert)]+list(map(str,arguments))
    def make(root,label,namespace,start=True):
        root.mkdir(mode=0o700);prefix=root/'installed'
        args=[native,'install','--prefix',prefix,'--sha256',native_hash,'--relay',issuer,'--root',root,'--name','pd-'+label,'--access-mode','os-user','--confirm-os-user-access','--allow-remote-https']
        r=subprocess.run(command(namespace,args),env=local_env,capture_output=True,timeout=35)
        assert r.returncode==0,'isolated native install refused'
        agent=prefix/'agent'
        p=subprocess.Popen(command(namespace,[agent,'remote','--pair-os-user','--prefix',prefix]),env=local_env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0)
        processes.append(p);buf=b'';until=time.monotonic()+25
        while time.monotonic()<until:
            readable,_,_=select.select([p.stdout],[],[],max(0,until-time.monotonic()))
            assert readable and p.poll() is None,'isolated native pairing ended prematurely'
            buf+=os.read(p.stdout.fileno(),4096)
            codes=re.findall(rb'^Pairing code: ([A-F0-9]{12})\r?$',buf,re.MULTILINE)
            if codes:break
        assert len(codes)==1
        code=codes[0].decode()
        assert req('/device/verify',obj={'user_code':code},headers=ah)[0]==200
        assert req('/device/approve',obj={'user_code':code},headers=bh)[0]==404
        assert req('/device/approve',obj={'user_code':code},headers=ah)[0]==200
        p.communicate(timeout=25);assert p.returncode==0
        receipt=json.loads((prefix/'os-user-pair.json').read_text())
        device=receipt['device_id'];uuid.UUID(device);devices.append(device)
        if not start:return device,receipt
        p=subprocess.Popen(command(namespace,[agent,'remote','--run-os-user','--prefix',prefix]),env=local_env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        processes.append(p);until=time.monotonic()+25
        while time.monotonic()<until:
            st,rows,_=req('/devices',headers=ah)
            if st==200 and any(r['id']==device and r['status']=='online' for r in rows):return device,p
            time.sleep(.08)
        raise AssertionError('isolated native peer never online')
    def digest(path):
        with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
    def copy(source,source_path,dest,dest_path):
        return tool(A2,'copy_device_file',{'sourceDeviceId':source,'sourcePath':str(source_path),'destinationDeviceId':dest,'destinationPath':str(dest_path)})['transfer_id']
    def spoof_private(receipt):
        # This actual TLS socket stays inside the Cloud namespace, with
        # private peer address. No client-supplied header can make it global.
        context=ssl.create_default_context(cafile=str(ca_cert))
        with socket.create_connection(('10.251.0.1',port),timeout=5) as tcp:
            with context.wrap_socket(tcp,server_hostname='localhost') as tls:
                key=base64.b64encode(secrets.token_bytes(16)).decode()
                headers=[
                    'GET /agent HTTP/1.1',f'Host: localhost:{port}',
                    'Connection: Upgrade','Upgrade: websocket','Sec-WebSocket-Version: 13',
                    'Sec-WebSocket-Key: '+key,'Authorization: Bearer '+receipt['device_token'],
                    'x-aic-handshake: full_grant_runtime_v1','x-aic-file-transfer: file_transfer_v1',
                    'x-aic-file-transfer-binary: file_transfer_binary_v1','x-aic-file-transfer-direct: file_transfer_direct_v1',
                    'x-aic-file-transfer-public-direct: file_transfer_public_direct_v1',
                    'CF-Connecting-IP: 11.42.0.2','X-Forwarded-For: 11.42.0.2','Forwarded: for=11.42.0.2',
                ]
                tls.sendall(('\r\n'.join(headers)+'\r\n\r\n').encode())
                response=b''
                while b'\r\n\r\n' not in response:
                    assert len(response)<16384
                    b=tls.recv(4096);assert b;response+=b
                head=response.split(b'\r\n\r\n',1)[0].lower()
                assert b' 101 ' in head and b'x-aic-file-transfer: file_transfer_v1' in head
                assert b'x-aic-file-transfer-public-direct:' not in head
    with tempfile.TemporaryDirectory(prefix='aic-public-direct-proof-') as td:
        root=pathlib.Path(td);root.chmod(0o700)
        try:
            a,ap=make(root/'a','source','aic-pd-src')
            d,dp=make(root/'d','destination','aic-pd-dst')
            f,fp=make(root/'f','fallback','aic-pd-fallback')
            private,receipt=make(root/'private','spoof-private',None,start=False)
            spoof_private(receipt)
            check('real authenticated private TLS peer cannot enable public direct with forged forwarding headers',True)
            source=root/'a'/'fixture.bin';source.write_bytes(secrets.token_bytes(2*1024*1024));expected=digest(source)
            target=root/'d'/'public.bin'
            assert tool(Btoken,'copy_device_file',{'sourceDeviceId':a,'sourcePath':str(source),'destinationDeviceId':d,'destinationPath':str(target)},True)
            done=wait_phase(copy(a,source,d,target),'completed')
            check('actual paired isolated globally-addressed IPv4 public direct transfers bytes and SHA over pinned TLS',done['transport']=='public_direct' and done['sha256']==expected==digest(target))
            back=root/'f'/'relay.bin';done=wait_phase(copy(a,source,f,back),'completed')
            check('actual unreachable public route is aborted on both peers and relays exact bytes',done['transport']=='relay_fallback' and done['sha256']==expected==digest(back))
            # Slow only this disposable source link so cancellation is
            # observed before commit, with real data progress, not a race.
            large=root/'a'/'cancel.bin'
            with large.open('wb') as out:out.seek(32*1024*1024-1);out.write(b'Z')
            subprocess.run(['sudo','-n','ip','netns','exec','aic-pd-src','tc','qdisc','add','dev','pd-agent','root','tbf','rate','16mbit','burst','64kb','latency','200ms'],check=True,capture_output=True)
            try:
                cancelled_path=root/'d'/'cancelled.bin'
                transfer=copy(a,large,d,cancelled_path);deadline=time.monotonic()+40
                while True:
                    state=status(transfer)
                    if state['phase']=='transferring' and state['transport']=='public_direct' and 0<state['bytes_transferred']<int(state['size']):break
                    assert time.monotonic()<deadline and state['phase'] not in ('failed','completed','cancelled','commit_uncertain'),'public direct never entered observable staged progress'
                    time.sleep(.04)
                tool(A2,'cancel_file_transfer',{'transferId':transfer})
                stopped=wait_phase(transfer,'cancelled')
                check('actual public direct cancellation aborts staged partial bytes without publishing target',not cancelled_path.exists() and stopped['phase']=='cancelled')
            finally:
                subprocess.run(['sudo','-n','ip','netns','exec','aic-pd-src','tc','qdisc','del','dev','pd-agent','root'],check=True,capture_output=True)
            g=tool(A2,'prepare_file_upload',{'deviceId':f,'path':str(root/'f'/'revoked.bin')})
            assert req('/device/revoke',obj={'device_id':f},headers=ah)[0]==200
            check('exact revoked destination invalidates outstanding grant; independent source remains live',
                  status(g['transfer_id'])['phase']=='authorization_lost' and not (root/'f'/'revoked.bin').exists() and ap.poll() is None)
            check('public transfer status remains scoped to true OAuth account/family',tool(Btoken,'file_transfer_status',{'transferId':transfer},True))
        finally:
            for device in devices:req('/device/revoke',obj={'device_id':device},headers=ah)
            for p in processes:
                if p.poll() is None:p.terminate()
                try:p.wait(timeout=7)
                except subprocess.TimeoutExpired:p.kill();p.wait()
