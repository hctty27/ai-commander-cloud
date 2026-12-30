"""Disposable real HAProxy TCP/TLS gateway, never used with production data."""
import csv,io,os,pathlib,socket,subprocess,time

class Gateway:
    def __init__(self,root,port,a,b,ca):
        self.root=pathlib.Path(root);self.socket=self.root/'gateway.sock';self.cid=None
        assert self.root.is_dir() and len({port,a,b})==3 and int(port)>1024 and int(a)>1024 and int(b)>1024
        assert pathlib.Path(ca).parent==self.root
        cfg=self.root/'gateway.cfg'
        cfg.write_text(f"""global
    stats socket /fixture/gateway.sock mode 600 level admin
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
    server a 127.0.0.1:{a} check check-ssl check-sni localhost verify required verifyhost localhost ca-file /fixture/{pathlib.Path(ca).name} inter 250ms fall 1 rise 1
    server b 127.0.0.1:{b} backup check check-ssl check-sni localhost verify required verifyhost localhost ca-file /fixture/{pathlib.Path(ca).name} inter 250ms fall 1 rise 1
""")
        r=subprocess.run(['docker','run','-d','--rm','--network','host','--user',f'{os.getuid()}:{os.getgid()}','-v',f'{self.root}:/fixture','haproxy:3.2-alpine','haproxy','-W','-db','-f','/fixture/gateway.cfg'],capture_output=True,text=True,timeout=120)
        assert r.returncode==0,'disposable HAProxy startup failed: '+r.stderr[-500:]
        self.cid=r.stdout.strip()
        try:self.wait('a','UP');self.wait('b','UP')
        except BaseException:
            logs=subprocess.run(['docker','logs',self.cid],capture_output=True,text=True,timeout=10)
            print('Disposable gateway diagnostics:',logs.stderr[-1500:],flush=True)
            self.close();raise
    def admin_state(self,server,state):
        assert server in ('a','b') and state in ('drain','ready')
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(2);s.connect(str(self.socket));s.sendall(f'set server cloud/{server} state {state}\n'.encode());s.shutdown(socket.SHUT_WR)
            raw=s.makefile('rb').read(4096)
        assert not raw.strip(),raw[:400]
        self.wait(server,'DRAIN' if state=='drain' else 'UP')
    def statuses(self):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(2);s.connect(str(self.socket));s.sendall(b'show stat\n');s.shutdown(socket.SHUT_WR)
            with s.makefile('rb') as f:
                raw=f.read(256*1024).decode()
        rows=csv.DictReader(io.StringIO(raw.lstrip('# ')))
        return {r['svname']:r['status'] for r in rows if r.get('pxname')=='cloud'}
    def wait(self,server,status,timeout=12):
        end=time.monotonic()+timeout
        while time.monotonic()<end:
            try:
                if self.statuses().get(server,'').startswith(status):return True
            except (OSError,KeyError):pass
            time.sleep(.15)
        raise AssertionError(f'gateway {server} did not reach {status}')
    def close(self):
        if self.cid:
            subprocess.run(['docker','rm','-f',self.cid],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
            self.cid=None
