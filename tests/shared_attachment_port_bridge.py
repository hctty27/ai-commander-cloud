"""Fixture-only exact loopback TCP passthrough across isolated net namespaces.

Only the disposable PG/NATS endpoints selected by the runner are bridged.
Unix paths are private. No application protocol, discovery, arbitrary target,
external address or proxy command is accepted.
"""
import os
import pathlib
import socket
import sys
import threading


def pump(source, destination):
    try:
        while True:
            data = source.recv(64 * 1024)
            if not data:
                break
            destination.sendall(data)
    except OSError:
        pass
    finally:
        try:
            destination.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def pair(conn, connect):
    try:
        with conn, connect() as peer:
            forward = threading.Thread(target=pump, args=(conn, peer), daemon=True)
            forward.start()
            pump(peer, conn)
            forward.join(timeout=10)
    except OSError:
        pass


mode, raw_path, raw_port = sys.argv[1:]
path = pathlib.Path(raw_path)
port = int(raw_port)
assert os.geteuid() != 0 and path.parent.is_dir() and 1024 < port <= 65535

if mode == "host":
    server = socket.socket(socket.AF_UNIX)
    assert not path.exists() and not path.is_symlink()
    server.bind(str(path))
    path.chmod(0o600)
    def target():
        peer = socket.create_connection(("127.0.0.1", port), timeout=15)
        # Preserve the original PG/NATS tiny-message latency across the
        # test-only Unix bridge; do not introduce Nagle/delayed ACK stalls.
        peer.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        peer.setblocking(True)
        return peer
elif mode == "guest":
    server = socket.socket(socket.AF_INET)
    server.bind(("127.0.0.1", port))
    def target():
        peer = socket.socket(socket.AF_UNIX)
        peer.connect(str(path))
        return peer
else:
    raise AssertionError("unknown fixture bridge direction")

server.listen(32)
while True:
    accepted, _ = server.accept()
    if mode == "guest":
        # The host listener is AF_UNIX; only the guest accepted TCP socket
        # needs the matching no-delay setting in this direction.
        accepted.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    threading.Thread(target=pair, args=(accepted, target), daemon=True).start()
