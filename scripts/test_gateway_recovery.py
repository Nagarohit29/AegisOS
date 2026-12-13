"""Live regression driven by smoke_windows_stack.ps1 -CheckRecovery."""

import json
import socket
import sys
from http.client import HTTPResponse

from gateway_test_support import GATEWAY_HOST, GATEWAY_PORT, test_agents
from soak_local_api import send_request


def rendezvous(stage, expected):
    print(stage, flush=True)
    if sys.stdin.readline().strip() != expected:
        raise RuntimeError("unexpected recovery test stage")


def check_interrupted_request(token):
    body = b'{"api_version":1,"operation":"system_info","request_id":"interrupted"}'
    headers = (
        f"POST /v1/operations HTTP/1.1\r\nHost: {GATEWAY_HOST}:{GATEWAY_PORT}\r\n"
        f"Authorization: Bearer {token}\r\nContent-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\nExpect: 100-continue\r\n\r\n"
    )
    with socket.create_connection((GATEWAY_HOST, GATEWAY_PORT), timeout=10) as client:
        client.sendall(headers.encode("ascii"))
        ready = b"HTTP/1.1 100 Continue\r\n\r\n"
        with client.makefile("rb") as stream:
            if stream.read(len(ready)) != ready:
                raise RuntimeError("gateway did not admit the read")
        # The parent owns the console broker. Stop it while the gateway waits
        # for this body, before the authorization record can be committed.
        rendezvous("admitted", "offline")
        client.sendall(body)
        with HTTPResponse(client) as response:
            response.begin()
            payload = json.loads(response.read(4096))
            if (response.status != 503 or payload.get("request_id") != "interrupted"
                    or payload.get("status") != "error" or "data" in payload
                    or payload.get("error", {}).get("code") != "audit_unavailable"):
                raise RuntimeError("expected a data-free audit failure")


def main():
    (_, token), = test_agents(1)
    send_request(token, "before")
    check_interrupted_request(token)
    rendezvous("refused", "online")
    send_request(token, "after")


if __name__ == "__main__":
    main()
