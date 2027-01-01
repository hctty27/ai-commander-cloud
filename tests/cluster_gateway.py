"""Disposable real HAProxy TCP/TLS gateway, never used with production data."""
import csv,io,os,pathlib,re,signal,socket,stat,subprocess,time

class Gateway:
    def __init__(self,root,port,a,b,ca,connection=None,cert=None,key=None):
        self.root=pathlib.Path(root).resolve(strict=True);self.socket=self.root/'gateway.sock';self.cid=None;self.proc=None
        assert self.root.is_dir() and len({port,a,b})==3 and int(port)>1024 and int(a)>1024 and int(b)>1024
        assert pathlib.Path(ca).parent.resolve(strict=True)==self.root
        assert not self.socket.exists() and not self.socket.is_symlink()
        native_root=os.environ.get('AIC_TEST_GATEWAY_NATIVE_ROOT')
        if os.environ.get('AIC_TEST_SHARED_ATTACHMENT')=='1':
            # A Docker --network host process would be in the runner's
            # namespace, not the isolated Cloud namespace. Never fall back
            # to it in this synthetic routed fixture.
            assert native_root and os.environ.get('GITHUB_ACTIONS')=='true' and os.environ.get('AIC_TEST_CLUSTER_GATEWAY')=='1'
        mount='/fixture'
        if native_root:
            assert os.environ.get('AIC_TEST_SHARED_ATTACHMENT')=='1' and os.environ.get('GITHUB_ACTIONS')=='true'
            assert os.geteuid()!=0 and os.geteuid()==os.getuid() and os.getegid()==os.getgid()
            native=pathlib.Path(native_root)
            fixture=pathlib.Path(os.environ['AIC_SHARED_ATTACHMENT_FIXTURE_DIR']).resolve(strict=True)
            assert native.name=='haproxy-native' and not native.is_symlink() and native.resolve(strict=True).parent==fixture
            native=native.resolve(strict=True)
            for path in (native,native/'lib',native/'loader',native/'haproxy',native/'image-id',*list((native/'lib').iterdir())):
                info=path.lstat()
                assert not path.is_symlink() and info.st_uid==os.getuid() and info.st_gid==os.getgid() and not info.st_mode & 0o077
            assert re.fullmatch(r'sha256:[0-9a-f]{64}',(native/'image-id').read_text().strip())
            assert os.access(native/'loader',os.X_OK) and os.access(native/'haproxy',os.X_OK)
            mount=str(self.root)
            # HAProxy config interpolation must never admit extra tokens.
            assert re.fullmatch(r'/[A-Za-z0-9_./-]+',mount) and re.fullmatch(r'[A-Za-z0-9_.-]+',pathlib.Path(ca).name)
        cfg=self.root/'gateway.cfg'
        cfg.write_text(f"""global
    stats socket {mount}/gateway.sock mode 600 level admin
defaults
    mode tcp
    timeout connect 2s
    timeout client 120s
    timeout server 120s
    timeout tunnel 120s
frontend entrance
    bind 127.0.0.1:{port}
    default_backend cloud
backend cloud
    option httpchk
    http-check send meth GET uri /health/ready ver HTTP/1.1 hdr Host localhost:{port}
    http-check expect status 200
    server a 127.0.0.1:{a} check check-ssl check-sni localhost verify required verifyhost localhost ca-file {mount}/{pathlib.Path(ca).name} inter 250ms fall 1 rise 1
    server b 127.0.0.1:{b} backup check check-ssl check-sni localhost verify required verifyhost localhost ca-file {mount}/{pathlib.Path(ca).name} inter 250ms fall 1 rise 1
""")
        if connection is not None:
            # The optional second stable backend is a real independent node;
            # ordinary unified fixtures keep their original TCP gateway.
            if isinstance(connection,int):connection=(connection,)
            assert len(connection) in (1,2) and len({port,a,b,*connection})==3+len(connection)
            assert all(p>1024 for p in connection)
            assert cert and key and pathlib.Path(cert).parent==self.root and pathlib.Path(key).parent==self.root
            pem=self.root/'gateway.pem'
            pem.write_bytes(pathlib.Path(cert).read_bytes()+pathlib.Path(key).read_bytes())
            pem.chmod(0o600)
            tls=f"ssl sni str(localhost) verify required verifyhost localhost ca-file {mount}/{pathlib.Path(ca).name} check check-sni localhost inter 250ms fall 1 rise 1"
            stable_servers='\n'.join(f'    server stable{i+1} 127.0.0.1:{backend} {tls}' for i,backend in enumerate(connection))
            cfg.write_text(f"""global
    stats socket {mount}/gateway.sock mode 600 level admin
defaults
    mode http
    timeout connect 2s
    timeout client 120s
    timeout server 120s
    timeout tunnel 120s
frontend entrance
    bind 127.0.0.1:{port} ssl crt {mount}/gateway.pem
    acl device_wss path -m str /agent
    acl public_file path_beg /file-transfer/upload/ /file-transfer/download/
    acl private_peer path_beg /file-transfer/internal-copy/ /internal/retained-result/
    http-request deny if private_peer
    use_backend connection if device_wss or public_file
    default_backend cloud
backend cloud
    balance roundrobin
    option httpchk
    http-check send meth GET uri /health/ready ver HTTP/1.1 hdr Host localhost:{port}
    http-check expect status 200
    server a 127.0.0.1:{a} {tls}
    server b 127.0.0.1:{b} {tls}
backend connection
    balance leastconn
    option httpchk
    http-check send meth GET uri /health/ready ver HTTP/1.1 hdr Host localhost:{port}
    http-check expect status 200
{stable_servers}
""")
        if native_root:
            # Use the exact staged official image's musl loader and private
            # dependency directory, without a container or a host exposure.
            self.log=self.root/'gateway-native.log'
            with self.log.open('xb') as log:
                self.proc=subprocess.Popen([str(native/'loader'),'--library-path',str(native/'lib'),
                    str(native/'haproxy'),'-W','-db','-f',str(cfg)],stdout=log,stderr=subprocess.STDOUT,close_fds=True,start_new_session=True)
        else:
            r=subprocess.run(['docker','run','-d','--rm','--network','host','--user',f'{os.getuid()}:{os.getgid()}','-v',f'{self.root}:/fixture','haproxy:3.2-alpine','haproxy','-W','-db','-f','/fixture/gateway.cfg'],capture_output=True,text=True,timeout=120)
            assert r.returncode==0,'disposable HAProxy startup failed: '+r.stderr[-500:]
            self.cid=r.stdout.strip()
        try:
            self.wait('a','UP');self.wait('b','UP')
            if connection is not None:
                for i in range(len(connection)):self.wait(f'stable{i+1}','UP')
            info=self.socket.lstat()
            assert stat.S_ISSOCK(info.st_mode) and stat.S_IMODE(info.st_mode)==0o600 and info.st_uid==os.getuid() and info.st_gid==os.getgid()
        except BaseException:
            if self.proc is not None:
                print('Disposable native gateway diagnostics:',self.log.read_bytes()[-1500:].decode(errors='replace'),flush=True)
            elif self.cid:
                logs=subprocess.run(['docker','logs',self.cid],capture_output=True,text=True,timeout=10)
                print('Disposable gateway diagnostics:',logs.stderr[-1500:],flush=True)
            self.close();raise
    def admin_state(self,server,state):
        assert server in ('a','b','stable1','stable2') and state in ('drain','ready')
        backend='cloud' if server in ('a','b') else 'connection'
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(2);s.connect(str(self.socket));s.sendall(f'set server {backend}/{server} state {state}\n'.encode());s.shutdown(socket.SHUT_WR)
            raw=s.makefile('rb').read(4096)
        assert not raw.strip(),raw[:400]
        self.wait(server,'DRAIN' if state=='drain' else 'UP')
    def statuses(self):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(2);s.connect(str(self.socket));s.sendall(b'show stat\n');s.shutdown(socket.SHUT_WR)
            with s.makefile('rb') as f:
                raw=f.read(256*1024).decode()
        rows=csv.DictReader(io.StringIO(raw.lstrip('# ')))
        return {r['svname']:r['status'] for r in rows if r.get('pxname') in ('cloud','connection')}
    def wait(self,server,status,timeout=12):
        end=time.monotonic()+timeout
        while time.monotonic()<end:
            if self.proc is not None and self.proc.poll() is not None:
                raise AssertionError('native fixture HAProxy exited before health status')
            try:
                if self.statuses().get(server,'').startswith(status):return True
            except (OSError,KeyError):pass
            time.sleep(.15)
        raise AssertionError(f'gateway {server} did not reach {status}')
    def close(self):
        if self.proc is not None:
            proc,self.proc=self.proc,None
            if proc.poll() is None:
                # This process owns its own session; only stop its exact
                # master/worker process group on fixture cleanup.
                try:os.killpg(proc.pid,signal.SIGTERM)
                except ProcessLookupError:pass
                try:proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    try:os.killpg(proc.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                    proc.wait(timeout=5)
        if self.cid:
            subprocess.run(['docker','rm','-f',self.cid],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
            self.cid=None
