"""Synthetic loopback-only opaque TCP gateway for environments without Docker.
The full CI fixture remains real HAProxy; this helper does not simulate TLS,
Cloud or native Agent. Existing connections never migrate.
"""
import socket, socketserver, threading, select

class Gateway:
    def __init__(self,root,port,a,b,ca):
        assert len({port,a,b})==3 and min(port,a,b)>1024
        self.backends={"a":a,"b":b};self.preferred="a";self.lock=threading.Lock()
        parent=self
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                with parent.lock:destination=parent.backends[parent.preferred]
                with socket.create_connection(("127.0.0.1",destination),timeout=3) as backend:
                    backend.settimeout(None)
                    self.request.settimeout(None)
                    peers={backend:self.request,self.request:backend}
                    while True:
                        readable,_,_=select.select(list(peers),[],[],120)
                        if not readable:return
                        for source in readable:
                            try:
                                data=source.recv(65536)
                                if not data:return
                                peers[source].sendall(data)
                            except OSError:return
        class Server(socketserver.ThreadingTCPServer):
            daemon_threads=True
            allow_reuse_address=True
        self.server=Server(("127.0.0.1",port),Handler)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
    def admin_state(self,server,state):
        assert server=="a" and state in ("drain","ready")
        with self.lock:self.preferred="b" if state=="drain" else "a"
    def close(self):
        self.server.shutdown();self.server.server_close();self.thread.join(timeout=2)
