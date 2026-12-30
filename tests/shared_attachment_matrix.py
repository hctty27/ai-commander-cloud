"""Actual MCP file input contract and isolated HTTPS provider, no vendor credentials.

The network runner places provider inside a private namespace with no default
route. Production URL/DNS/TLS policy stays unchanged. Only synthetic, immutable
file bytes and disposable account/device state are used.
"""
import hashlib
import json
import os
import pathlib
import re
import secrets
import select
import socket
import ssl
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROVIDER = "attachment-one.fixture.aic.example.net"
REDIRECT = "attachment-two.fixture.aic.example.net"
PRIVATE = "attachment-private.fixture.aic.example.net"
MIXED = "attachment-mixed.fixture.aic.example.net"
WRONG_CERT = "attachment-wrong-cert.fixture.aic.example.net"
PUBLIC_ADDRESS = "11.251.0.2"
PAYLOAD = bytes(range(256)) * 4096 + b"\x00\xffsynthetic-attachment"
SHA256 = hashlib.sha256(PAYLOAD).hexdigest()
TICKET = "synthetic-capability-only"
ALLOWED = ("payload", "redirect", "private_redirect", "mixed_redirect", "downgrade", "stalled")


def provider(directory, certificate, key):
    directory = pathlib.Path(directory)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(certificate, key)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass  # Source path/query/credentials never belong in diagnostics.

        def event(self, label, phase):
            # Only server-generated fixture IDs and fixed event tags.
            with (directory / (self.fixture_id + ".events")).open("a") as stream:
                stream.write(label + ":" + phase + "\n")

        def do_GET(self):
            parsed = urllib.parse.urlsplit(self.path)
            match = re.fullmatch(r"/([a-f0-9]{32})/([a-z_]+)", parsed.path)
            if (not match or match[2] not in ALLOWED or parsed.query != "ticket=" + TICKET or
                    self.headers.get("Host") not in (PROVIDER, REDIRECT)):
                self.send_error(404)
                return
            self.fixture_id, route = match.groups()
            forbidden = ("Authorization", "Proxy-Authorization", "Cookie", "Referer")
            if any(self.headers.get_all(key) for key in forbidden) or self.headers.get("Accept-Encoding") != "identity":
                self.event(route, "forbidden_header")
                self.send_error(403)
                return
            self.event(route, "request")
            if route in ("redirect", "private_redirect", "mixed_redirect", "downgrade"):
                target = {"redirect": REDIRECT, "private_redirect": PRIVATE,
                          "mixed_redirect": MIXED, "downgrade": REDIRECT}[route]
                scheme = "http" if route == "downgrade" else "https"
                self.send_response(302)
                self.send_header("Location", f"{scheme}://{target}/{self.fixture_id}/payload?ticket={TICKET}")
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(PAYLOAD)))
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Connection", "close")
            self.end_headers()
            try:
                if route == "payload":
                    self.wfile.write(PAYLOAD)
                    self.wfile.flush()
                    self.event(route, "sent")
                    return
                half = len(PAYLOAD) // 2
                self.wfile.write(PAYLOAD[:half])
                self.wfile.flush()
                self.event(route, "partial")
                # No autonomous body continuation. These explicit synthetic
                # controls let the test prove Cloud dropped the pending read
                # when the exact authority was cancelled or revoked.
                deadline = time.monotonic() + 25
                while time.monotonic() < deadline:
                    if (directory / (self.fixture_id + ".release")).exists():
                        self.wfile.write(PAYLOAD[half:])
                        self.wfile.flush()
                        self.event(route, "released")
                        return
                    if select.select([self.connection], [], [], .05)[0]:
                        self.connection.settimeout(.2)
                        try:
                            b = self.connection.recv(1)
                            if not b:
                                self.event(route, "disconnected")
                                return
                            self.event(route, "unexpected_body")
                            return
                        except (TimeoutError, ssl.SSLWantReadError):
                            continue
                        except OSError:
                            self.event(route, "disconnected")
                            return
                self.event(route, "timed_out")
            except OSError:
                self.event(route, "disconnected")

    server = ThreadingHTTPServer((PUBLIC_ADDRESS, 443), Handler)
    server.daemon_threads = True
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    (directory / "ready").write_text("ready\n")
    server.serve_forever()


def execute(*, start, status, member, owner, other_family, device, root, primary,
            sibling, create_revocable, check, revoke_other_family=None):
    """start/status(token, tool, args) return actual MCP tool results.

    The clustered harness supplies distinct ingress functions; standalone
    passes the same function. create_revocable(kind) returns exact new space id
    and revoke/cleanup functions; these create only synthetic shares.
    """
    assert os.environ.get("AIC_TEST_SHARED_ATTACHMENT") == "1"
    directory = pathlib.Path(os.environ["AIC_SHARED_ATTACHMENT_FIXTURE_DIR"])
    assert directory.is_dir() and (directory / "ready").is_file()
    root = pathlib.Path(root)

    def wait(test, seconds=20):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            result = test()
            if result:
                return result
            time.sleep(.05)
        raise AssertionError("synthetic attachment condition did not arrive")

    def events(ident):
        try:
            return (directory / (ident + ".events")).read_text().splitlines()
        except FileNotFoundError:
            return []

    def request_id():
        return secrets.token_hex(16)

    def args(ident, path, space, route="payload", host=PROVIDER):
        out = {"deviceId": device, "path": str(path),
               "file": {"file_id": "file_synthetic_" + ident,
                        "download_url": f"https://{host}/{ident}/{route}?ticket={TICKET}",
                        "mime_type": "application/octet-stream", "file_name": "synthetic.bin"}}
        if space is not None:
            out["spaceId"] = space
        return out

    def result(r):
        assert not r.get("isError", False), "provider import was not admitted"
        body = json.loads(r["content"][0]["text"])
        assert "transfer_id" in body
        # No signed URL, file identifier, capability, raw transfer header,
        # filename, or provider query is returned by the import operation.
        serialized = json.dumps(r)
        assert all(value not in serialized for value in
                   (TICKET, "file_synthetic_", PROVIDER, REDIRECT, "transfer_capability", "authorization_header"))
        return body

    def admitted(ident, path, space, route="payload", host=PROVIDER, token=member):
        return result(start(token, "upload_attachment", args(ident, path, space, route, host)))["transfer_id"]

    def progress(transfer, token=member):
        r = status(token, "file_transfer_status", {"transferId": transfer})
        return result(r) if not r.get("isError", False) else None

    def inaccessible(transfer, token):
        return all(fn(token, action, {"transferId": transfer}).get("isError", False)
                   for fn in (start, status) for action in ("file_transfer_status", "cancel_file_transfer"))

    def completed(transfer, path, token=member):
        def ready():
            state = result(status(token, "file_transfer_status", {"transferId": transfer}))
            assert state["phase"] not in ("failed", "cancelled", "authorization_lost", "commit_uncertain")
            return state if state["phase"] == "completed" else None
        state = wait(ready)
        assert state["sha256"] == SHA256 and path.read_bytes() == PAYLOAD

    def failed(transfer, path):
        def terminal():
            state = status(member, "file_transfer_status", {"transferId": transfer})
            if state.get("isError", False):
                return True  # The exact canceled entry may already be retired.
            state = result(state)
            assert state["phase"] not in ("completed", "ready", "commit_uncertain")
            return state["phase"] in ("failed", "cancelled", "authorization_lost")
        wait(terminal)
        assert not path.exists()

    # Validate actual MCP tool metadata, supported ChatGPT structured reference
    # and cross-host public HTTPS redirect with no credentials forwarded.
    catalog = start(member, "__catalog__", {})
    descriptor = next(t for t in catalog["tools"] if t["name"] == "upload_attachment")
    assert descriptor["_meta"]["openai/fileParams"] == ["file"] and "spaceId" in descriptor["inputSchema"]["properties"]
    ident = request_id(); path = root / ("attachment-" + ident)
    transfer = admitted(ident, path, primary, route="redirect")
    assert inaccessible(transfer, owner) and (not other_family or inaccessible(transfer, other_family))
    completed(transfer, path)
    assert events(ident) == ["redirect:request", "payload:request", "payload:sent"]
    check("shared provider import exact public HTTPS redirect SHA and real OAuth family isolation", True)

    denied = request_id(); denied_path = root / ("attachment-" + denied)
    missing_space = str(__import__("uuid").uuid4())
    rejected = [args(denied, denied_path, missing_space), args(denied, denied_path, None)]
    # No selector is ambiguous because the device is explicitly shared to two spaces.
    bad_reference = args(denied, denied_path, primary)
    bad_reference["file"]["headers"] = {"Authorization": "fixture-not-forwardable"}
    rejected.append(bad_reference)
    for reference in rejected:
        assert start(member, "upload_attachment", reference).get("isError", False)
    assert events(denied) == [] and not denied_path.exists()
    check("shared attachment rejects wrong/ambiguous space and arbitrary credentials before provider request", True)

    for kind, host, expected in (("private_redirect", PROVIDER, ["private_redirect:request"]),
                                 ("mixed_redirect", PROVIDER, ["mixed_redirect:request"]),
                                 ("downgrade", PROVIDER, ["downgrade:request"]),
                                 ("payload", PRIVATE, []),
                                 ("payload", MIXED, []),
                                 ("payload", WRONG_CERT, [])):
        ident = request_id(); path = root / ("attachment-" + ident)
        r = start(member, "upload_attachment", args(ident, path, primary, kind, host))
        if not r.get("isError", False):
            failed(result(r)["transfer_id"], path)
        assert not path.exists() and events(ident) == expected
    check("shared attachment rejects private or mixed DNS, unsafe redirect and wrong TLS identity", True)

    # A distinct synthetic share for each revoke prevents interference with
    # the established primary and sibling receipts. Stalled provider bodies
    # are canceled before any native write or final content hash admission.
    for kind in ("member", "device"):
        space, revoke, cleanup = create_revocable(kind)
        ident = request_id(); path = root / ("attachment-" + ident)
        try:
            transfer = admitted(ident, path, space, route="stalled")
            wait(lambda: "stalled:partial" in events(ident))
            wait(lambda: (progress(transfer) or {}).get("bytes_transferred", 0) > 0)
            assert inaccessible(transfer, owner) and (not other_family or inaccessible(transfer, other_family))
            revoked_at = time.monotonic()
            revoke()
            wait(lambda: "stalled:disconnected" in events(ident), seconds=8)
            assert time.monotonic() - revoked_at < 8
            assert inaccessible(transfer, member) and not path.exists()
            retry = request_id()
            assert start(member, "upload_attachment", args(retry, path, space)).get("isError", False)
            assert events(retry) == [] and "stalled:released" not in events(ident)
        finally:
            # The provider cannot continue an abandoned failed test forever.
            (directory / (ident + ".release")).touch()
            cleanup()
    check("exact member and device-share revocation cancel stalled provider HTTPS body without native destination", True)

    ident = request_id(); path = root / ("attachment-" + ident)
    transfer = admitted(ident, path, sibling, route="stalled")
    try:
        wait(lambda: "stalled:partial" in events(ident))
        wait(lambda: (progress(transfer) or {}).get("bytes_transferred", 0) > 0)
        result(status(member, "cancel_file_transfer", {"transferId": transfer}))
        wait(lambda: "stalled:disconnected" in events(ident), seconds=8)
        assert not path.exists()
    finally:
        (directory / (ident + ".release")).touch()
    check("same OAuth family cancels pending provider body without overwriting destination", True)

    if other_family and revoke_other_family:
        ident = request_id(); path = root / ("attachment-" + ident)
        transfer = admitted(ident, path, sibling, route="stalled", token=other_family)
        try:
            wait(lambda: "stalled:partial" in events(ident))
            wait(lambda: (progress(transfer, other_family) or {}).get("bytes_transferred", 0) > 0)
            # Same account/client but a different grant family cannot control
            # this operation, even before its exact OAuth family is revoked.
            assert inaccessible(transfer, member) and inaccessible(transfer, owner)
            revoke_other_family()
            wait(lambda: "stalled:disconnected" in events(ident), seconds=8)
            assert not path.exists() and inaccessible(transfer, member)
        finally:
            (directory / (ident + ".release")).touch()
        check("exact durable OAuth family revocation cancels pending provider body, sibling family stays separate", True)

    # Other receipts and personal provider semantics remain unchanged.
    for token, space in ((member, sibling), (owner, None)):
        ident = request_id(); path = root / ("attachment-" + ident)
        transfer = admitted(ident, path, space, token=token)
        completed(transfer, path, token)
        assert events(ident) == ["payload:request", "payload:sent"]
    check("independent sibling share and personal provider imports still commit exact SHA", True)


if __name__ == "__main__":
    assert len(sys.argv) == 4
    provider(*sys.argv[1:])
