"""Diagnostic-only PG/Unix bridge latency comparison; no external connections."""
import ctypes as C
import ctypes.util
import hashlib
import os
import pathlib
import socket
import statistics
import struct
import subprocess
import tempfile
import time

base = pathlib.Path("tests/shared_attachment_port_bridge.py").read_text()
assert hashlib.sha1(f"blob {len(base.encode())}\0".encode()+base.encode()).hexdigest()=="33de35186872ed4124e8f158d71dff1e7113c31e"
pgport = int(os.environ["PG_FIXTURE_PORT"])
assert 1024 < pgport < 65536
def variant(guest_port, nodelay):
    # Distinct loopback ports permit the exact Unix bridge path in one
    # disposable runner network namespace; production fixture ports match
    # because its scopes are distinct.
    s=base.replace('server.bind(("127.0.0.1", port))',f'server.bind(("127.0.0.1", {guest_port}))')
    if nodelay:
        s=s.replace('peer.setblocking(True)','peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)\n        peer.setblocking(True)')
        s=s.replace('accepted, _ = server.accept()','accepted, _ = server.accept()\n    if mode == "guest":\n        accepted.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)')
    return s

def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]

def ready(test):
    until=time.monotonic()+8
    while time.monotonic()<until:
        try:
            if test():return
        except OSError:pass
        time.sleep(.02)
    raise AssertionError("exact bridge listener did not become ready")

lib=C.CDLL(ctypes.util.find_library("pq") or "libpq.so.5")
def sig(name,restype,args):
    f=getattr(lib,name);f.restype=restype;f.argtypes=args;return f
conn=sig("PQconnectdb",C.c_void_p,[C.c_char_p])
status=sig("PQstatus",C.c_int,[C.c_void_p])
finish=sig("PQfinish",None,[C.c_void_p])
clear=sig("PQclear",None,[C.c_void_p])
rstatus=sig("PQresultStatus",C.c_int,[C.c_void_p])
get=sig("PQgetvalue",C.c_char_p,[C.c_void_p,C.c_int,C.c_int])
simple=sig("PQexec",C.c_void_p,[C.c_void_p,C.c_char_p])
params=sig("PQexecParams",C.c_void_p,[C.c_void_p,C.c_char_p,C.c_int,C.c_void_p,C.POINTER(C.c_char_p),C.c_void_p,C.c_void_p,C.c_int])
def checked(result,expected):
    try:
        assert result and rstatus(result)==expected
        if expected==2:assert get(result,0,0)==b"42"
    finally:
        if result:clear(result)

def libpq_work(port,n=50):
    c=conn(f"host=127.0.0.1 port={port} dbname=postgres user=fixture sslmode=disable connect_timeout=3".encode())
    assert status(c)==0
    samples=[]
    try:
        v=(C.c_char_p*1)(b"41")
        for i in range(n+5):
            start=time.perf_counter()
            checked(simple(c,b"BEGIN"),1)
            checked(params(c,b"SELECT $1::integer+1",1,None,v,None,None,0),2)
            checked(simple(c,b"COMMIT"),1)
            if i>=5:samples.append((time.perf_counter()-start)*1000)
    finally:finish(c)
    return samples

def exact(s,n):
    data=bytearray()
    while len(data)<n:
        part=s.recv(n-len(data))
        assert part
        data.extend(part)
    return bytes(data)
def receive(s):
    results=[]
    while True:
        typ=exact(s,1)
        length=struct.unpack("!I",exact(s,4))[0]
        assert 4<=length<=65536
        data=exact(s,length-4)
        assert typ!=b"E","disposable PG extended query refused"
        if typ==b"R":assert data==b"\0\0\0\0","fixture must use trust"
        if typ==b"D":results.append(data)
        if typ==b"Z":return results
def msg(typ,data):return typ+struct.pack("!I",len(data)+4)+data

def raw_work(port,n=35):
    # Real PG wire-protocol extended query: small Parse/Bind/Describe/
    # Execute/Sync messages intentionally submitted in separate writes to
    # reproduce response/ack fragmentation; same bytes/timing every variant.
    with socket.create_connection(("127.0.0.1",port),timeout=4) as s:
        s.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
        s.settimeout(4)
        startup=struct.pack("!I",196608)+b"user\0fixture\0database\0postgres\0\0"
        s.sendall(struct.pack("!I",len(startup)+4)+startup)
        receive(s)
        messages=[msg(b"P",b"\0SELECT $1::integer+1\0"+struct.pack("!HI",1,23)),
                  msg(b"B",b"\0\0"+struct.pack("!HHI",0,1,2)+b"41"+struct.pack("!H",0)),
                  msg(b"D",b"P\0"),msg(b"E",b"\0"+struct.pack("!I",0)),msg(b"S",b"")]
        samples=[]
        for i in range(n+5):
            t=time.perf_counter()
            for m in messages:
                s.sendall(m);time.sleep(.001)
            assert receive(s)==[struct.pack("!HI",1,2)+b"42"]
            if i>=5:samples.append((time.perf_counter()-t)*1000)
        return samples

def report(label,values):
    values=sorted(values)
    print(f"{label} n={len(values)} median_ms={statistics.median(values):.3f} p95_ms={values[int(.95*len(values))-1]:.3f} mean_ms={statistics.mean(values):.3f}",flush=True)
def both(label,port):
    report(label+" libpq_tx_extended",libpq_work(port))
    report(label+" fragmented_pg_extended",raw_work(port))

with tempfile.TemporaryDirectory(prefix="aic-private-bridge-latency-") as d:
    d=pathlib.Path(d)
    both("direct",pgport)
    for label,nodelay in (("baseline_first",False),("nodelay_first",True),("baseline_repeat",False),("nodelay_repeat",True)):
        gp=free();path=d/(label+".sock");src=d/(label+".py")
        src.write_text(variant(gp,nodelay))
        h=g=None
        try:
            h=subprocess.Popen(["python3",str(src),"host",str(path),str(pgport)],stdout=subprocess.DEVNULL)
            ready(path.is_socket)
            g=subprocess.Popen(["python3",str(src),"guest",str(path),str(pgport)],stdout=subprocess.DEVNULL)
            def listen():
                with socket.create_connection(("127.0.0.1",gp),timeout=.2):return True
            ready(listen)
            both(label,gp)
        finally:
            for p in (g,h):
                if p and p.poll() is None:p.terminate();p.wait(timeout=5)
print("PASS identical real PG workload across private Unix bridge variants",flush=True)
