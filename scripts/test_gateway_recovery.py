"""Live regression driven by smoke_windows_stack.ps1 -CheckRecovery."""

import json
import socket
import sys
import time
from contextlib import ExitStack
from http.client import HTTPResponse

from gateway_test_support import GATEWAY_HOST, GATEWAY_PORT, test_agents
from soak_local_api import send_request


def rendezvous(stage, expected):
    print(stage, flush=True)
    if sys.stdin.readline().strip() != expected:
        raise RuntimeError("unexpected recovery test stage")


def admit_read(stack, token, index):
    request_id = f"interrupted-{index}"
    body = json.dumps({
        "api_version": 1, "operation": "system_info", "request_id": request_id,
    }).encode("ascii")
    headers = (
        f"POST /v1/operations HTTP/1.1\r\nHost: {GATEWAY_HOST}:{GATEWAY_PORT}\r\n"
        f"Authorization: Bearer {token}\r\nContent-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\nExpect: 100-continue\r\n\r\n"
    )
    client = stack.enter_context(socket.create_connection((GATEWAY_HOST, GATEWAY_PORT), timeout=3))
    client.sendall(headers.encode("ascii"))
    ready = b"HTTP/1.1 100 Continue\r\n\r\n"
    with client.makefile("rb") as stream:
        if stream.read(len(ready)) != ready:
            raise RuntimeError("gateway did not admit the read")
    return client, body, request_id


def check_interrupted_requests(token):
    with ExitStack() as stack:
        pending = [admit_read(stack, token, index) for index in range(10)]
        # The parent stops its console broker after admission. Release all
        # bodies together and require every reply within one client window.
        rendezvous("admitted", "offline")
        deadline = time.monotonic() + 3
        for client, body, _ in pending:
            client.sendall(body)
        for client, _, request_id in pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("gateway stalled during broker outage")
            client.settimeout(remaining)
            with HTTPResponse(client) as response:
                response.begin()
                payload = json.loads(response.read(4096))
                if (response.status != 503 or payload.get("request_id") != request_id
                        or payload.get("status") != "error" or "data" in payload
                        or payload.get("error", {}).get("code") != "audit_unavailable"):
                    raise RuntimeError("expected a data-free audit failure")
        if time.monotonic() > deadline:
            raise TimeoutError("gateway missed the shared outage deadline")


def main():
    (_, token), = test_agents(1)
    send_request(token, "before")
    check_interrupted_requests(token)
    rendezvous("refused", "online")
    send_request(token, "after")


if __name__ == "__main__":
    main()
