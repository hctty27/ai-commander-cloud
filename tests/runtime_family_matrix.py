"""Disposable actual native TLS family retention. The TCP proxy only forwards
loopback ciphertext and deliberately drops the exact synthetic Agent transport.
No production credentials, routes, devices, file data or external network.
"""
import hashlib,json,os,pathlib,re,select,secrets,socket,subprocess,tempfile,threading,time,urllib.parse,urllib.request,urllib.error,ssl,uuid,shlex

class WireProxy:
    def __init__(self, port):
        self.target=('127.0.0.1',port)
        self.server=socket.socket();self.server.bind(('127.0.0.1',0));self.server.listen();self.server.settimeout(.2)
        self.url=f'https://localhost:{self.server.getsockname()[1]}'
        self.lock=threading.Lock();self.active=set();self.enabled=True;self.closed=False;self.pause_upstream=False;self.finished=0
        self.thread=threading.Thread(target=self.accept,daemon=True);self.thread.start()
    def accept(self):
        while not self.closed:
            try:peer,_=self.server.accept()
            except (OSError,TimeoutError):continue
            with self.lock:
                if not self.enabled or self.closed: peer.close();continue
            try:upstream=socket.create_connection(self.target,timeout=2)
            except OSError:peer.close();continue
            peer.settimeout(2);upstream.settimeout(2)
            with self.lock:
                if not self.enabled or self.closed:peer.close();upstream.close();continue
                self.active.add(peer);self.active.add(upstream)
            threading.Thread(target=self.pump,args=(peer,upstream),daemon=True).start()
    def pump(self,a,b):
        try:
            while True:
                ready,_,_=select.select([b] if self.pause_upstream else [a,b],[],[],.1)
                for src in ready:
                    data=src.recv(65536)
                    if not data:return
                    (b if src is a else a).sendall(data)
        except (OSError,ValueError):pass
        finally:
            with self.lock:
                self.active.discard(a);self.active.discard(b);self.finished+=1
            for s in (a,b):s.close()
    def cut(self):
        with self.lock:
            self.enabled=False
            for s in list(self.active):
                try:s.shutdown(socket.SHUT_RDWR)
                except OSError:pass
                s.close()
            self.active.clear()
    def restore(self):
        with self.lock:self.enabled=True
    def close(self):
        self.closed=True;self.cut();self.server.close();self.thread.join(timeout=1)

def execute(req,issuer,ca_cert,A,Acsrf,Btoken,grant_rows,refresh,revoke,introspect,restart,check,label,proxy):
    assert os.geteuid()!=0 and issuer.startswith('https://localhost:')
    (client1,t1,r1),(same_client,t2,r2),(client3,t3,r3),(client4,t4,r4)=grant_rows
    assert same_client==client1 and client3!=client1 and client4==client3 and len({t1,t2,t3,t4})==4
    native=pathlib.Path(os.environ['AIC_FILE_TRANSFER_AGENT']).resolve()
    sha=hashlib.sha256(native.read_bytes()).hexdigest()
    owner={'Cookie':A,'Origin':issuer,'X-AIC-CSRF':Acsrf}
    env={k:v for k,v in os.environ.items() if not k.startswith('AIC_')}|{'AIC_TLS_CA':str(ca_cert)}
    slow_hash=os.environ.get('AIC_TEST_RUNTIME_FAMILY_SLOW_HASH')=='1'
    if slow_hash:env['AIC_TEST_FAMILY_SLOW_HASH']='1'
    assert proxy.url==issuer;proxy.restore()
    runtime=None;device=None
    def tool(token,name,args=None):
        st,b,h=req('/mcp',obj={'jsonrpc':'2.0','id':401,'method':'tools/call','params':{'name':name,'arguments':args or {}}},headers={'Authorization':'Bearer '+token,'Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'})
        if st==200 and 'raw' in b:
            values=[json.loads(line[6:]) for line in b['raw'].splitlines() if line.startswith('data: ')]
            b=next(v for v in values if v.get('id')==401)
        assert st==200 and 'result' in b, 'actual OAuth family MCP request refused'
        return b['result']
    def call(token,name,args=None):
        result=tool(token,name,{'deviceId':device,**(args or {})})
        end=time.monotonic()+20
        while (result.get('structuredContent') or {}).get('status') in ('pending','executing','deferred'):
            cid=result['structuredContent']['call_id'];assert time.monotonic()<end;time.sleep(.06)
            result=tool(token,'get_tool_result',{'call_id':cid})
        content=result.get('structuredContent') or {}
        return content['result'] if content.get('status') in ('completed','failed') and isinstance(content.get('result'),dict) else result
    def good(token,name,args=None):
        result=call(token,name,args);assert not result.get('isError',False), 'actual native family call denied: '+name;return result
    def wait(fn,seconds=15):
        end=time.monotonic()+seconds
        while time.monotonic()<end:
            value=fn()
            if value:return value
            time.sleep(.06)
        raise AssertionError('actual family transition timed out')
    def owner_row():
        st,rows,_=req('/devices',headers=owner);assert st==200
        return next((r for r in rows if r['id']==device),{})
    def mcp_row(token):
        result=tool(token,'list_devices');assert not result.get('isError',False)
        return next((r for r in json.loads(result['content'][0]['text']) if r['id']==device),{})
    def identity(pid):
        try:
            fields=pathlib.Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].strip().split()
            return fields[19] if fields[0]!='Z' else None
        # procfs can return ESRCH if a process exits between open and read.
        except (FileNotFoundError, ProcessLookupError):return None
    def owned(token):return {entry['pid'] for entry in good(token,'list_sessions')['structuredContent']['sessions']}
    def cat(token):
        pid=good(token,'start_process',{'command':'cat','timeout_ms':100})['structuredContent']['pid'];ident=identity(pid);assert ident;return pid,ident
    def still(pid_identity):return identity(pid_identity[0])==pid_identity[1]
    def online():return owner_row().get('status')=='online'
    def offline():return owner_row().get('status')=='offline'
    def retained_status(token):
        row=mcp_row(token);return row.get('status')=='offline' and row.get('reconnecting') is True
    with tempfile.TemporaryDirectory(prefix='aic-family-native-') as tmp:
        root=pathlib.Path(tmp);root.chmod(0o700);prefix=root/'installed';sample=root/'sample.txt';sample.write_text('family search marker\n'*10000)
        try:
            result=subprocess.run([str(native),'install','--prefix',str(prefix),'--sha256',sha,'--relay',proxy.url,'--root',str(root),'--name','family-fixture-'+label,'--access-mode','os-user','--confirm-os-user-access','--allow-remote-https'],env=env,capture_output=True,timeout=30)
            assert result.returncode==0,'actual family install refused'
            installed=prefix/'agent'
            pairing=subprocess.Popen([str(installed),'remote','--pair-os-user','--prefix',str(prefix)],env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0)
            try:
                raw=b'';end=time.monotonic()+20;code=None
                while time.monotonic()<end and not code:
                    ready,_,_=select.select([pairing.stdout],[],[],max(0,end-time.monotonic()));assert ready
                    chunk=os.read(pairing.stdout.fileno(),4096)
                    if not chunk:
                        known=('full-account pairing start refused','error sending request','connection refused','certificate','TLS','timed out','invalid','proxy','relay origin changed','Permission denied')
                        clean=raw.decode('utf-8','replace')
                        raise AssertionError('actual native pair exited: '+str(pairing.poll())+' categories='+','.join(x for x in known if x.lower() in clean.lower())+' http='+','.join(re.findall(r'HTTP ([0-9]{3})',clean)))
                    assert len(raw)+len(chunk)<=8192;raw+=chunk
                    found=re.search(rb'^Pairing code: ([A-F0-9]{12})\r?$',raw,re.MULTILINE)
                    if found:code=found[1].decode('ascii')
                assert code
                st,opts,_=req('/device/verify',obj={'user_code':code},headers=owner);assert st==200 and opts['requested_access']=='full_current_account_v1'
                assert req('/device/approve',obj={'user_code':code},headers=owner)[:2]==(200,{'approved':True,'requested_access':'full_current_account_v1'})
                pairing.communicate(timeout=20);assert pairing.returncode==0
            finally:
                if pairing.poll() is None:pairing.kill();pairing.wait()
            pair_before=(prefix/'os-user-pair.json').read_bytes();device=json.loads(pair_before)['device_id'];uuid.UUID(device)
            runtime=subprocess.Popen([str(installed),'remote','--resume-os-user','--prefix',str(prefix)],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            wait(online);native_pid=runtime.pid
            p1,p2,p3=cat(t1),cat(t2),cat(t3)
            check(label+' actual distinct clients and same-client OAuth sibling own only their exact terminal handles',owned(t1)=={p1[0]} and owned(t2)=={p2[0]} and owned(t3)=={p3[0]})
            forced=call(t3,'force_terminate',{'pid':p1[0]})
            check(label+' same-account foreign family cannot read or terminate an owned process',call(t2,'read_process_output',{'pid':p1[0],'timeout_ms':100}).get('isError',False) and not forced.get('isError',False) and forced['content'][0]['text']==f'No active session found for PID {p1[0]}' and call(t3,'kill_process',{'pid':p1[0]}).get('isError',False) and still(p1))
            original=good(t1,'get_config')['structuredContent']['config']['fileReadLineLimit']; changed=17 if original!=17 else 18
            good(t1,'set_config_value',{'key':'fileReadLineLimit','value':changed})
            check(label+' original same-device ordinary line-limit preference is shared while handles stay family-owned',good(t2,'get_config')['structuredContent']['config']['fileReadLineLimit']==changed and good(t3,'get_config')['structuredContent']['config']['fileReadLineLimit']==changed and owned(t3)=={p3[0]})
            good(t1,'set_config_value',{'key':'fileReadLineLimit','value':original})
            check(label+' foreign account cannot address this paired device',call(Btoken,'list_sessions').get('isError',False))
            search=good(t1,'start_search',{'path':str(root),'pattern':'sample','searchType':'files','streaming':True})['structuredContent']['sessionId']
            pargs={'path':str(sample),'streaming':True,'byteLength':4096}
            cursor=good(t1,'read_file',pargs)['structuredContent']['nextCursor'];assert cursor
            check(label+' family-specific continuation handles cannot cross same device or account',call(t2,'get_more_search_results',{'sessionId':search,'length':1}).get('isError',False) and call(t3,'read_file',pargs|{'cursor':cursor}).get('isError',False))
            if slow_hash:
                # Native debug fixture hook paces actual source OpenRead SHA
                # bytes over at least 36s; no synthetic progress is accepted.
                # Cloud must renew multiple independent live leases while the
                # real transfer worker owns the same WSS. Do not allow any
                # intermediate reconnect to mask a missed renewal.
                healthy=root/'healthy-hash.bin';payload=b'family-healthy-hash-0123456789'*65536;healthy.write_bytes(payload)
                before=time.monotonic();finished=proxy.finished
                transfer=tool(t4,'download_device_file',{'deviceId':device,'path':str(healthy)});assert not transfer.get('isError',False)
                grant=json.loads(transfer['content'][0]['text']);transfer_id=grant['transfer_id']
                def progress():return json.loads(tool(t4,'file_transfer_status',{'transferId':transfer_id})['content'][0]['text'])
                def ready():
                    current=progress();assert current['phase'] not in ('failed','cancelled','commit_uncertain') and online() and proxy.finished==finished and all(map(still,(p1,p2,p3)))
                    return current if current['phase']=='ready' else None
                status=wait(ready,85)
                check(label+' healthy actual 36s+ native SHA transfer demultiplexes lease renewal without sibling cleanup or reconnect',time.monotonic()-before>=36 and status['size']==len(payload) and status['sha256']==hashlib.sha256(payload).hexdigest() and proxy.finished==finished)
                assert grant['download_url'].startswith(issuer+'/file-transfer/download/')
                opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(ca_cert))))
                with opener.open(urllib.request.Request(grant['download_url'],headers={'Authorization':grant['authorization_header']}),timeout=10) as response:
                    assert response.read(len(payload)+1)==payload
                assert not tool(t4,'cancel_file_transfer',{'transferId':transfer_id}).get('isError',False)
                healthy.unlink()
            else:
                time.sleep(12) # actual live heartbeat-based renewal, never fake time
            check(label+' healthy live renewals retain independent owned processes',all(map(still,(p1,p2,p3))))
            marker=root/'once.txt'
            command='printf once >> '+shlex.quote(str(marker))+'; sleep 6'
            delayed=tool(t4,'start_process',{'deviceId':device,'command':command,'timeout_ms':3000})
            cid=(delayed.get('structuredContent') or {}).get('call_id');assert cid
            wait(marker.exists);assert marker.read_text()=='once'
            proxy.cut();wait(offline);wait(lambda:retained_status(t1))
            check(label+' actual transport loss marks offline/reconnecting, not online; no new work and no cross-account device visibility',owner_row().get('reconnecting') is True and not retained_status(t4) and retained_status(t2) and retained_status(t3) and call(t1,'read_file',{'path':str(sample)}).get('isError',False) and not mcp_row(Btoken) and all(map(still,(p1,p2,p3))))
            proxy.restore();wait(online,20)
            check(label+' same live agent resumes exact family handles without new pairing or replay',runtime.pid==native_pid and runtime.poll() is None and (prefix/'os-user-pair.json').read_bytes()==pair_before and marker.read_text()=='once' and p1[0] in owned(t1) and owned(t2)=={p2[0]} and owned(t3)=={p3[0]} and all(map(still,(p1,p2,p3))) and 'reconnecting' not in owner_row())
            check(label+' actual search and streaming file continuation remain same family after reconnect',not call(t1,'get_more_search_results',{'sessionId':search,'length':1}).get('isError',False) and good(t1,'read_file',pargs|{'cursor':cursor})['structuredContent']['byteOffset']==4096)
            status=wait(lambda:(r if (r:=tool(t4,'get_tool_result',{'call_id':cid})['structuredContent']).get('status') not in ('pending','executing','deferred') else None))
            check(label+' foreground interrupted outcome is explicit and never silently replayed',status['status']=='interrupted' and status.get('outcome_uncertain') is True and marker.read_text()=='once' and tool(t2,'get_tool_result',{'call_id':cid}).get('isError',False))
            st,rotated,_=refresh(r1,client1);assert st==200;t1new=rotated['access_token']
            check(label+' actual token refresh keeps exact same family handles',p1[0] in owned(t1new))
            assert refresh(r1,client1)[0]==400 and not introspect(t1new)['active'] and introspect(t2)['active']
            wait(lambda:not still(p1),12)
            check(label+' replay revokes only originating family and cleans owned process without disconnecting siblings',online() and still(p2) and still(p3) and owned(t2)=={p2[0]} and owned(t3)=={p3[0]})
            # Actual held source descriptor plus blocked upstream ciphertext
            # makes an origin revoke occur while a real transfer control is
            # outstanding, not merely an artificial queued status. Sparse
            # fixture allocates no large disk object; no data is published.
            large=root/'large-sparse-transfer.bin'
            with large.open('wb') as f:f.truncate(8*1024**3)
            assert large.stat().st_blocks*512 < 1024*1024
            baseline=proxy.finished;proxy.pause_upstream=True
            try:
                transfer=tool(t2,'download_device_file',{'deviceId':device,'path':str(large)})
                assert not transfer.get('isError',False)
                grant=json.loads(transfer['content'][0]['text']);assert grant['phase']=='preparing'
                def held_source():
                    for fd in pathlib.Path(f'/proc/{native_pid}/fd').iterdir():
                        try:
                            if os.readlink(fd)==str(large):return True
                        except FileNotFoundError:pass
                    return False
                wait(held_source,12)
                revoke(t2,client1);assert not introspect(t2)['active']
                wait(lambda:proxy.finished>baseline,12);wait(offline,8)
            finally:proxy.pause_upstream=False
            wait(online,20);wait(lambda:not still(p2),12)
            check(label+' actual outstanding transfer origin revoke closes recoverably; exact sibling survives, no transfer replay',runtime.pid==native_pid and still(p3) and owned(t3)=={p3[0]} and large.stat().st_size==8*1024**3)
            # The revoked one-transfer capability cannot deliver even though
            # the surviving sibling's same-account device is online again.
            assert grant['download_url'].startswith(issuer+'/file-transfer/download/')
            opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(ca_cert))))
            try:response=opener.open(urllib.request.Request(grant['download_url'],headers={'Authorization':grant['authorization_header']}),timeout=4)
            except urllib.error.HTTPError as error:response=error
            with response:assert response.status in (401,403,404,409,410)
            assert tool(t3,'file_transfer_status',{'transferId':grant['transfer_id']}).get('isError',False)
            large.unlink()
            p4=cat(t4);proxy.cut();wait(offline);assert retained_status(t4) and still(p4) and still(p3)
            revoke(t4,client4);assert not introspect(t4)['active'];proxy.restore();wait(online,20);wait(lambda:not still(p4),12)
            check(label+' offline exact family revocation denies resume, preserves sibling lease',still(p3) and owned(t3)=={p3[0]})
            proxy.cut();wait(offline);wait(lambda:not still(p3),36)
            check(label+' disconnected native lease expires locally even without Cloud messages',runtime.poll() is None and not still(p3) and 'reconnecting' not in owner_row())
            proxy.restore();wait(online,20)
            assert not owned(t3)
            p4=cat(t3);proxy.cut();wait(offline);assert retained_status(t3) and still(p4)
            restart();proxy.restore();wait(online,20);wait(lambda:not still(p4),12)
            check(label+' actual Cloud restart loses retention registry and refuses old handles without repeating work',runtime.pid==native_pid and not owned(t3) and marker.read_text()=='once' and (prefix/'os-user-pair.json').read_bytes()==pair_before)
            p5=cat(t3);st,data,_=req('/device/disconnect',obj={'device_id':device},headers=owner);assert st==200 and not data.get('isError',False)
            runtime.wait(timeout=15);wait(lambda:not still(p5),12);wait(offline)
            check(label+' explicit owner stop terminates known device work, no reconnect badge or automatic rejoin',runtime.returncode==0 and 'reconnecting' not in owner_row() and (prefix/'os-user-pair.json').read_bytes()==pair_before)
            return device
        finally:
            proxy.pause_upstream=False;proxy.restore()
            if runtime and runtime.poll() is None:
                runtime.terminate()
                try:runtime.wait(timeout=8)
                except subprocess.TimeoutExpired:runtime.kill();runtime.wait()
            if device:
                assert req('/device/revoke',obj={'device_id':device},headers=owner)[0] in (200,404)
