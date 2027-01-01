"""Two real HTTPS Cloud ingress processes, PG and TLS NATS; disposable accounts only."""
import concurrent.futures
import json
import time
import uuid


def execute(req, peer_req, owner, sibling, foreign, check):
    def call(request, token, name, args):
        status, body, _ = request(
            "/mcp",
            obj={"jsonrpc": "2.0", "id": 981, "method": "tools/call",
                 "params": {"name": name, "arguments": args}},
            headers={"Authorization": "Bearer " + token,
                     "Accept": "application/json, text/event-stream",
                     "MCP-Protocol-Version": "2025-11-25"},
        )
        assert status == 200, status
        if "raw" in body:
            body = next(json.loads(line[6:]) for line in body["raw"].splitlines()
                        if line.startswith("data: ") and json.loads(line[6:]).get("id") == 981)
        return body["result"]

    def code(result):
        return result.get("structuredContent", {}).get("code")

    args = {"deviceId": str(uuid.uuid4()), "path": "/nonexistent-synthetic"}
    before = call(req, owner, "get_monthly_usage", {})
    ingress = (req, peer_req)

    # Two OAuth families for the same account hit two real TLS ingress nodes.
    # The fixture deliberately configures a low rate (1/s, burst=4).
    start = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
        routes = [(ingress[i % 2], (owner, sibling)[i % 2])
                  for i in range(16)]
        results = list(executor.map(lambda item: call(*item, "read_file", args), routes))
    elapsed = time.monotonic() - start
    admitted = [i for i, r in enumerate(results)
                if code(r) != "account_temporarily_throttled"]
    # Bound refill by observed wall time; both nodes must return the exact
    # temporary throttle, not unauthorized or generic connection failure.
    assert len(admitted) <= 4 + int(elapsed) + 1, (len(admitted), elapsed, results)
    assert len(admitted) >= 4, (len(admitted), results)
    assert all(any(code(results[i]) == "account_temporarily_throttled"
                   for i in range(n, len(results), 2)) for n in (0, 1))
    assert all(r.get("isError") for r in results), results
    check("same-account two-family burst is shared across two real HTTPS ingress nodes", True)
    assert code(call(peer_req, foreign, "read_file", args)) != "account_temporarily_throttled"
    check("separate account keeps access while abusive account cools down", True)
    assert not call(req, sibling, "list_devices", {}).get("isError")
    assert code(call(req, owner, "get_tool_result", {"call_id": str(uuid.uuid4())})) != "account_temporarily_throttled"
    assert code(call(peer_req, sibling, "cancel_file_transfer", {"transferId": str(uuid.uuid4())})) != "account_temporarily_throttled"
    print("two-ingress synthetic burst elapsed_seconds=%.3f admitted=%d refused=%d" % (elapsed, len(admitted), len(results)-len(admitted)), flush=True)
    after = call(peer_req, owner, "get_monthly_usage", {})
    assert before["content"] == after["content"]
    check("usage and device listing remain accessible; no charge for rejected work", True)
    time.sleep(1.1)
    assert code(call(peer_req, sibling, "read_file", args)) != "account_temporarily_throttled"
    check("automatic recovery after short cooldown", True)
