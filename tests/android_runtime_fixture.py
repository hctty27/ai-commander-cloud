"""Synthetic Android peer speaks the actual HTTPS pairing + WSS + MCP runtime.
No phone and no production credentials; validates Cloud transport boundaries.
"""
import base64
import hashlib
import json
import os
import secrets
import socket
import sqlite3
import ssl
import struct
import threading
import time
import urllib.parse
import uuid
import zlib

MODE = "android_accessibility_v1"
HANDSHAKE = "full_grant_runtime_v1"


class Peer:
    def __init__(self, issuer, ca_cert, token, platform, handshake=HANDSHAKE, direct_address=None):
        origin = urllib.parse.urlparse(issuer)
        ctx = ssl.create_default_context(cafile=str(ca_cert))
        self.sock = ctx.wrap_socket(socket.create_connection(direct_address or (origin.hostname, origin.port), timeout=10), server_hostname=origin.hostname)
        self.sock.settimeout(10)
        self.file = self.sock.makefile("rb")
        key = base64.b64encode(os.urandom(16)).decode()
        fields = [
            "GET /agent HTTP/1.1", f"Host: {origin.netloc}", f"Authorization: Bearer {token}",
            "Connection: Upgrade", "Upgrade: websocket", "Sec-WebSocket-Version: 13", f"Sec-WebSocket-Key: {key}",
            f"X-Aic-Handshake: {handshake}", f"X-Aic-Platform: {platform}",
            "X-Aic-Release-Version: v0.1.0",
        ]
        self.sock.sendall(("\r\n".join(fields) + "\r\n\r\n").encode())
        self.status = int(self.file.readline().decode().split()[1])
        self.headers = {}
        while True:
            line = self.file.readline()
            if line in (b"\r\n", b""):
                break
            name, value = line.decode().split(":", 1)
            self.headers[name.lower()] = value.strip()
        if self.status == 101:
            expected = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            assert self.headers.get("sec-websocket-accept") == expected

    def send(self, value, opcode=1):
        payload = json.dumps(value, separators=(",", ":")).encode() if opcode == 1 else value
        mask = os.urandom(4)
        n = len(payload)
        header = bytes([0x80 | opcode, 0x80 | n]) if n < 126 else bytes([0x80 | opcode, 0x80 | 126]) + struct.pack("!H", n)
        self.sock.sendall(header + mask + bytes(c ^ mask[i % 4] for i, c in enumerate(payload)))

    def recv(self):
        while True:
            h = self.file.read(2)
            assert len(h) == 2 and h[0] & 0x80 and not h[1] & 0x80
            opcode, n = h[0] & 0x0f, h[1] & 0x7f
            if n == 126:
                n = struct.unpack("!H", self.file.read(2))[0]
            elif n == 127:
                n = struct.unpack("!Q", self.file.read(8))[0]
            assert n <= 2 * 1024 * 1024
            data = self.file.read(n)
            assert len(data) == n
            if opcode == 9:
                self.send(data, opcode=10)
                continue
            if opcode == 8:
                return ("close", struct.unpack("!H", data[:2])[0])
            assert opcode == 1
            return json.loads(data)

    def close(self):
        self.file.close()
        self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *unused):
        self.close()


def execute(req, issuer, ca_cert, owner_headers, foreign_headers, owner_token, foreign_token, check, relaydb=None, *, mcp_req=None, direct_address=None, route_check=None):
    mcp_req = mcp_req or req
    verifier = secrets.token_urlsafe(32)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    st, start, _ = req("/device/start", obj={"name": "synthetic-android", "code_challenge": challenge, "requested_access": MODE})
    assert st == 200 and start["requested_access"] == MODE
    code = start["user_code"]
    st, verified, _ = req("/device/verify", obj={"user_code": code}, headers=owner_headers)
    check("Android owner receives explicit access mode", st == 200 and verified["requested_access"] == MODE)
    check("Android pairing rejects foreign owner and downgraded approval", req("/device/approve", obj={"user_code": code, "requested_access": MODE}, headers=foreign_headers)[0] == 404 and req("/device/approve", obj={"user_code": code}, headers=owner_headers)[0] == 400)
    st, body, _ = req("/device/approve", obj={"user_code": code, "requested_access": MODE}, headers=owner_headers)
    assert st == 200 and body == {"approved": True, "requested_access": MODE}
    st, pair, _ = req("/device/poll", obj={"device_code": start["device_code"], "code_verifier": verifier, "requested_access": MODE})
    assert st == 200 and pair["access_grant"]["mode"] == MODE
    device, token, grant = pair["device_id"], pair["device_token"], pair["access_grant"]
    uuid.UUID(device)

    def mcp(bearer, name, args):
        st, body, _ = mcp_req("/mcp", obj={"jsonrpc":"2.0", "id":907, "method":"tools/call", "params":{"name":name,"arguments":args}}, headers={"Authorization":"Bearer "+bearer,"Accept":"application/json, text/event-stream","MCP-Protocol-Version":"2025-11-25"})
        if st == 200 and "result" not in body and isinstance(body.get("raw"), str):
            for line in body["raw"].splitlines():
                if line.startswith("data: "):
                    value = json.loads(line[6:])
                    if value.get("id") == 907:
                        body = value
                        break
        assert st == 200 and "result" in body
        return body["result"]

    def complete(result):
        deadline = time.monotonic() + 10
        while (result.get("structuredContent") or {}).get("status") in ("pending", "executing", "deferred"):
            assert time.monotonic() < deadline
            cid = result["structuredContent"]["call_id"]
            time.sleep(.1)
            result = mcp(owner_token, "get_tool_result", {"call_id":cid})
        return result

    try:
        with Peer(issuer, ca_cert, token, "linux", direct_address=direct_address) as peer:
            check("Android grant cannot claim desktop platform", peer.status == 400)
        # Match the Kotlin Agent's explicit Verify transcript before Start.
        with Peer(issuer, ca_cert, token, "android", "full_grant_handshake_v1", direct_address=direct_address) as peer:
            assert peer.status == 101
            verify_hello = {"type":"full_grant_hello_v1", "device_id":device, "access_grant":grant, "client_nonce":secrets.token_urlsafe(32)}
            peer.send(verify_hello)
            challenge = peer.recv()
            assert challenge["type"] == "full_grant_challenge_v1" and challenge["access_grant"] == grant
            peer.send({**challenge, "type":"full_grant_confirm_v1"})
            verified = peer.recv()
            check("Android typed Verify succeeds before runtime activation", verified == {**challenge, "type":"full_grant_verified_v1", "status":"pending_activation"} and peer.recv() == ("close",1000))
        time.sleep(.1)
        with Peer(issuer, ca_cert, token, "android", direct_address=direct_address) as peer:
            assert peer.status == 101
            check("Android does not negotiate desktop file/family/share/update headers", all(not x.startswith(("x-aic-file", "x-aic-runtime-family", "x-aic-shared", "x-aic-update")) for x in peer.headers))
            hello = {"type":"full_runtime_hello_v1", "device_id":device, "access_grant":grant, "client_nonce":secrets.token_urlsafe(32), "execution_contract":MODE}
            peer.send(hello)
            ready = peer.recv()
            assert ready["type"] == "full_runtime_challenge_v1" and ready["access_grant"] == grant and ready["execution_contract"] == MODE
            peer.send({**ready, "type":"full_runtime_ready_v1"})
            active = peer.recv()
            assert active == {**ready, "type":"full_runtime_activated_v1"}
            peer.send({**active, "type":"full_runtime_confirm_active_v1"})
            ack = peer.recv()
            assert ack == {**ready, "type":"full_runtime_ready_ack_v1"}
            deadline = time.monotonic() + 5
            while True:
                st, rows, _ = req("/devices", headers=owner_headers)
                if any(r["id"] == device and r["status"] == "online" and r.get("platform") == "android" for r in rows):
                    break
                assert time.monotonic() < deadline
                time.sleep(.1)
            check("Authenticated Android WSS ready and platform reported", st == 200 and any(r["id"] == device and r["platform"] == "android" for r in rows))
            if route_check is not None:
                deadline = time.monotonic() + 8
                while not route_check():
                    assert time.monotonic() < deadline
                    time.sleep(.1)
                st, peer_rows, _ = mcp_req("/devices", headers=owner_headers)
                check("Android actual split-node route: WSS A, owner listing and MCP B",
                      st == 200 and any(r["id"] == device and r.get("status") == "online" and r.get("platform") == "android" for r in peer_rows))

            check("Android owner-only MCP denies cross-account, desktop shell, and injected selector", all(mcp(bearer, name, args).get("isError") for bearer, name, args in [
                (foreign_token, "android_status", {"deviceId":device}),
                (owner_token, "start_process", {"deviceId":device,"command":"echo synthetic"}),
                (owner_token, "android_snapshot", {"deviceId":device,"screenshot":"true"}),
                (owner_token, "android_status", {"deviceId":device,"space_id":str(uuid.uuid4())}),
            ]))
            output = {}
            def invoke():
                try:
                    output["result"] = complete(mcp(owner_token, "android_snapshot", {"deviceId":device, "screenshot":True}))
                except Exception as exc:
                    output["error"] = exc
            thread = threading.Thread(target=invoke, daemon=True)
            thread.start()
            job = peer.recv()
            assert job["device_id"] == device and job["access_grant"] == grant and job["session_generation"] == ready["session_generation"]
            assert job["tool"] == "android_snapshot" and job["args"] == {"screenshot":True}
            sentinel = "synthetic-visible-tree"
            # A generated single blue pixel is not a real screenshot; it
            # exercises the MCP image envelope and deferred in-memory result.
            def chunk(kind, body):
                return struct.pack("!I", len(body)) + kind + body + struct.pack("!I", zlib.crc32(kind+body))
            png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack("!IIBBBBB",1,1,8,2,0,0,0)) + chunk(b"IDAT",zlib.compress(b"\x00\x00\x00\xff")) + chunk(b"IEND",b"")
            image_data = base64.b64encode(png).decode()
            time.sleep(.65)  # Force real deferred retrieval (>500ms).
            peer.send({k:job[k] for k in ("id","device_id","session_generation","access_grant")} | {"result":{"content":[{"type":"text","text":sentinel},{"type":"image","mimeType":"image/png","data":image_data}]}})
            thread.join(10)
            assert not thread.is_alive() and "error" not in output
            check("Actual deferred MCP Android snapshot and image round-trip through typed WSS", sentinel in json.dumps(output["result"]) and image_data in json.dumps(output["result"]))
            private_input = "SYNTHETIC-ANDROID-INPUT-" + secrets.token_hex(8)
            output.clear()
            def invoke_action():
                try:
                    output["result"] = complete(mcp(owner_token, "android_action", {"deviceId":device, "revision":"synthetic-rev", "action":"set_text", "nodeId":"0.1", "text":private_input}))
                except Exception as exc:
                    output["error"] = exc
            thread = threading.Thread(target=invoke_action, daemon=True)
            thread.start()
            call = peer.recv()
            assert call["tool"] == "android_action" and call["args"]["text"] == private_input
            peer.send({k:call[k] for k in ("id","device_id","session_generation","access_grant")} | {"result":{"content":[{"type":"text","text":"synthetic action done"}]}})
            thread.join(10)
            assert not thread.is_alive() and "error" not in output
            if relaydb is not None:
                with sqlite3.connect(relaydb) as db:
                    rows = [json.loads(raw) for (raw,) in db.execute("SELECT record_json FROM remote_calls WHERE id IN (?,?)", (job["id"], call["id"]))]
                    audit = "\n".join(raw for (raw,) in db.execute("SELECT event_json FROM audit"))
                check("Android input and snapshot payload are absent from durable call records and audit", len(rows)==2 and all(row.get("result") is None and row.get("ephemeral_result") is True for row in rows) and all(secret not in json.dumps(rows)+audit for secret in (private_input, sentinel, image_data)))
            if route_check is not None:
                check("Android action and deferred screenshot both routed B to exact WSS A", route_check())

            check("Owner revokes Android binding", req("/device/revoke", obj={"device_id":device}, headers=owner_headers)[0] == 200)
            check("Native Android socket observes revocation", peer.recv()[0] == "close")
        with Peer(issuer, ca_cert, token, "android", direct_address=direct_address) as peer:
            check("Revoked Android token cannot reconnect", peer.status == 401)
    finally:
        req("/device/revoke", obj={"device_id":device}, headers=owner_headers)
    if route_check is not None:
        deadline = time.monotonic() + 8
        while True:
            st, rows, _ = mcp_req("/devices", headers=owner_headers)
            if st == 200 and not any(r["id"] == device for r in rows):
                break
            assert time.monotonic() < deadline
            time.sleep(.1)
        check("Android revocation visible on both Cloud nodes", True)
