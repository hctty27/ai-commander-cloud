"""Diagnostic-only actual native HAProxy in the sealed attachment namespace."""
import hashlib
import http.server
import os
import pathlib
import socket
import ssl
import stat
import tempfile
import threading
import time
from cluster_gateway import Gateway
from tls_fixture import ca, leaf

assert os.geteuid()!=0
assert os.environ.get("AIC_TEST_SHARED_ATTACHMENT")=="1"
assert os.environ.get("AIC_TEST_GATEWAY_NATIVE_ROOT")

def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]

def der_hash(cert):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pathlib.Path(cert).read_text())).hexdigest()

class Backend:
    def __init__(self,port,gateway_port,cert,key,marker):
        self.health=0
        self.apps=0
        self.attempts=0
        outer=self
        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version="HTTP/1.1"
            def log_message(self,*_):pass
            def do_GET(self):
                assert self.headers["Host"]==f"localhost:{gateway_port}"
                if self.path=="/health/ready":
                    outer.health+=1; body=b"ready"
                elif self.path=="/marker":
                    outer.apps+=1;body=marker
                else:
                    self.send_error(404);return
                self.send_response(200)
                self.send_header("Content-Length",str(len(body)))
                self.send_header("Connection","close")
                self.end_headers()
                self.wfile.write(body)
        class Server(http.server.ThreadingHTTPServer):
            allow_reuse_address=True
            daemon_threads=True
            def get_request(self):
                try:return super().get_request()
                finally:outer.attempts+=1
        self.server=Server(("127.0.0.1",port),Handler)
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert,key)
        self.server.socket=context.wrap_socket(self.server.socket,server_side=True)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
    def close(self):
        self.server.shutdown();self.server.server_close();self.thread.join(timeout=5)

with tempfile.TemporaryDirectory(prefix="aic-native-gateway-proof-") as td:
    root=pathlib.Path(td)
    root.chmod(0o700)
    good_ca,good_key=ca(root,"canonical")
    bad_ca,bad_key=ca(root,"wrong-authority")
    a_cert,a_key=leaf(root,good_ca,good_key,"node-a","DNS:localhost")
    b_cert,b_key=leaf(root,good_ca,good_key,"node-b","DNS:localhost")
    bad_cert,bad_leaf=leaf(root,bad_ca,bad_key,"wrong-ca-node","DNS:localhost")
    wrong_host,wrong_key=leaf(root,good_ca,good_key,"wrong-host-node","DNS:wrong-host.fixture.aic.example.net")
    gateway_port,ap,bp=free(),free(),free()
    assert len({gateway_port,ap,bp})==3
    a=Backend(ap,gateway_port,a_cert,a_key,b"node-a")
    b=Backend(bp,gateway_port,b_cert,b_key,b"node-b")
    g=None
    def request(cert,marker):
        with socket.create_connection(("127.0.0.1",gateway_port),timeout=3) as raw:
            with ssl.create_default_context(cafile=str(good_ca)).wrap_socket(raw,server_hostname="localhost") as s:
                assert hashlib.sha256(s.getpeercert(binary_form=True)).hexdigest()==der_hash(cert)
                s.sendall(f"GET /marker HTTP/1.1\r\nHost: localhost:{gateway_port}\r\nConnection: close\r\n\r\n".encode())
                body=s.makefile("rb").read()
                assert body.startswith(b"HTTP/1.1 200 ") and body.split(b"\r\n\r\n",1)[1]==marker
    def wait_check(backend,minimum=1):
        end=time.monotonic()+6
        while time.monotonic()<end:
            if backend.health>=minimum:return
            time.sleep(.05)
        raise AssertionError("actual canonical HTTPS health request absent")
    def wait_attempt(backend):
        end=time.monotonic()+6
        while time.monotonic()<end:
            if backend.attempts:return
            time.sleep(.05)
        raise AssertionError("actual TLS health handshake absent")
    def no_route():
        try:
            with socket.create_connection(("127.0.0.1",gateway_port),timeout=3) as raw:
                with ssl.create_default_context(cafile=str(good_ca)).wrap_socket(raw,server_hostname="localhost"):
                    raise AssertionError("untrusted backend became routable")
        except (OSError,ssl.SSLError):
            pass
    try:
        g=Gateway(root,gateway_port,ap,bp,good_ca)
        assert g.cid is None and g.proc and g.proc.poll() is None
        pid=g.proc.pid
        assert os.readlink(f"/proc/{pid}/ns/net")==os.readlink("/proc/self/ns/net")
        process_status=pathlib.Path(f"/proc/{pid}/status").read_text().splitlines()
        assert next(s for s in process_status if s.startswith("Uid:")).split()[1:]==[str(os.getuid())]*4
        assert next(s for s in process_status if s.startswith("Gid:")).split()[1:]==[str(os.getgid())]*4
        socket_info=g.socket.lstat()
        assert stat.S_ISSOCK(socket_info.st_mode) and stat.S_IMODE(socket_info.st_mode)==0o600
        assert socket_info.st_uid==os.getuid() and socket_info.st_gid==os.getgid()
        wait_check(a);wait_check(b)
        g.wait("a","UP");g.wait("b","UP")
        request(a_cert,b"node-a")
        print("PASS exact image HAProxy native nonroot same guest namespace owner-only admin socket and TLS passthrough",flush=True)
        g.admin_state("a","drain")
        request(b_cert,b"node-b")
        g.admin_state("a","ready")
        request(a_cert,b"node-a")
        print("PASS actual HAProxy drain/restore switches the canonical TLS peer exactly",flush=True)
        for cert,key,label in ((bad_cert,bad_leaf,"wrong CA"),(wrong_host,wrong_key,"wrong canonical hostname")):
            b.close()
            b=Backend(bp,gateway_port,cert,key,b"not-authorized")
            g.wait("b","DOWN")
            wait_attempt(b)
            assert g.statuses()["b"].startswith("DOWN")
            g.admin_state("a","drain")
            no_route()
            assert b.health==0 and b.apps==0
            g.admin_state("a","ready")
            request(a_cert,b"node-a")
            b.close()
            b=Backend(bp,gateway_port,b_cert,b_key,b"node-b")
            g.wait("b","UP");wait_check(b)
            g.admin_state("a","drain")
            request(b_cert,b"node-b")
            g.admin_state("a","ready")
            print(f"PASS {label} rejected before HTTP health/data and exact valid backend recovered",flush=True)
        g.close()
        assert g.proc is None
        try:
            with socket.create_connection(("127.0.0.1",gateway_port),timeout=.5):
                raise AssertionError("native gateway listener survived exact cleanup")
        except OSError:pass
        print("PASS native fixture gateway process and listener stopped",flush=True)
    finally:
        if g:g.close()
        a.close();b.close()
