#!/usr/bin/env python3
"""Local AegisOS gateway smoke test; Python standard library only."""

import argparse
import concurrent.futures
import json
import os
import re
import socket
import subprocess
import time
from http.client import HTTPConnection
from pathlib import Path

from gateway_test_support import (
    GATEWAY_HOST, GATEWAY_PORT, isolated_store, request, require_plain_path, test_agents,
)


def release_cli():
    target = Path(__file__).resolve(strict=True).parents[1] / "target"
    cli = target / "release" / ("aegisctl.exe" if os.name == "nt" else "aegisctl")
    for path in (target, cli.parent, cli):
        require_plain_path(path)
    if not cli.is_file():
        raise ValueError("missing release CLI")
    return cli


def check_redirected_enrollment():
    store = isolated_store()
    result = subprocess.run(
        [release_cli(), "agent", "create"],
        input="Redirected smoke test\nsystem_info_read\nENROLL\n",
        text=True, capture_output=True, timeout=5, check=False,
    )
    if (result.returncode != 1 or "interactive terminal" not in result.stderr
            or re.search(r"[0-9a-f]{64}", result.stdout + result.stderr, re.I)
            or any(store.iterdir())):
        raise RuntimeError("redirected enrollment did not fail safely")


def check_session_refusal(headers, expected_status, expected_code):
    """Keep credentials on loopback and never print response data on failure."""
    connection = HTTPConnection(GATEWAY_HOST, GATEWAY_PORT, timeout=3)
    try:
        path = "/v1/approval-session?plan_hash=" + "a" * 64
        connection.request("GET", path, headers=headers)
        with connection.getresponse() as response:
            assert response.status == expected_status, "unexpected session lookup status"
            assert response.getheader("Cache-Control") == "no-store"
            body = response.read(4097)
            assert len(body) <= 4096, "oversized session denial"
            payload = json.loads(body)
            assert payload["error"]["code"] == expected_code
            assert "data" not in payload
            assert not re.search(rb"session_id|secret|[0-9a-f]{64}", body, re.I)
    finally:
        connection.close()


def raw_http_status(request_bytes):
    """Send one deliberately raw HTTP/1.1 request and return its status."""
    with socket.create_connection((GATEWAY_HOST, GATEWAY_PORT), timeout=3) as connection:
        connection.settimeout(3)
        connection.sendall(request_bytes)
        response = bytearray()
        while True:
            try:
                chunk = connection.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            response.extend(chunk)

    status_line = bytes(response).split(b"\r\n", 1)[0]
    match = re.fullmatch(rb"HTTP/1\.[01] ([0-9]{3})(?: .*)?", status_line)
    assert match, "gateway returned no valid HTTP status line"
    return int(match.group(1))


def raw_connection_close_seconds(request_bytes):
    """Send an incomplete header and measure the server's connection deadline."""
    started = time.monotonic()
    with socket.create_connection((GATEWAY_HOST, GATEWAY_PORT), timeout=3) as connection:
        connection.settimeout(13)
        connection.sendall(request_bytes)
        response = bytearray()
        while True:
            chunk = connection.recv(4096)
            if not chunk:
                break
            response.extend(chunk)
    assert not response, "unexpected response to an incomplete header"
    return time.monotonic() - started


def main():
    if not __debug__:
        raise RuntimeError("smoke checks require Python assertions")
    args = parse_args()

    check_redirected_enrollment()
    [(agent_id, token)] = test_agents(1, process_list=args.expect_process_list)
    body = json.dumps({
        "api_version": 1,
        "request_id": "smoke-system-info",
        "operation": "system_info",
    })
    base_headers = {
        "Host": f"{GATEWAY_HOST}:{GATEWAY_PORT}",
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
    }

    status, payload = request(body, base_headers)
    assert status == args.expected_system_status, status
    if status == 501:
        assert payload["error"]["code"] == "unsupported_platform"
    else:
        assert payload["status"] == "ok" and isinstance(payload.get("data"), dict)

    utf8_headers = dict(base_headers)
    utf8_headers["Content-Type"] = "application/json; charset=utf-8"
    assert request(body, utf8_headers)[0] == args.expected_system_status

    invalid_content_type = dict(base_headers)
    invalid_content_type["Content-Type"] = "application/jsonp"
    assert request(body, invalid_content_type)[0] == 415

    check_process_list(base_headers, args.expect_process_list)

    bad_host = dict(base_headers)
    bad_host["Host"] = f"attacker.invalid:{GATEWAY_PORT}"
    assert request(body, bad_host)[0] == 403

    browser_origin = dict(base_headers)
    browser_origin["Origin"] = "https://attacker.invalid"
    assert request(body, browser_origin)[0] == 403

    no_auth = dict(base_headers)
    no_auth.pop("Authorization")
    assert request(body, no_auth)[0] == 401
    check_session_refusal(no_auth, 401, "unauthorized")
    check_session_refusal(base_headers, 403, "capability_not_granted")

    # Exercise framing rules using raw HTTP to control duplicate headers.
    raw_prefix = (
        f"POST /v1/operations HTTP/1.1\r\n"
        f"Host: {GATEWAY_HOST}:{GATEWAY_PORT}\r\n"
        "Content-Type: application/json\r\n"
        f"Authorization: Bearer {token}\r\n"
    ).encode("ascii")
    body_bytes = body.encode("utf-8")
    missing_length = raw_prefix + b"\r\n"
    assert raw_http_status(missing_length) == 400

    invalid_length = raw_prefix + b"Content-Length: invalid\r\n\r\n"
    assert raw_http_status(invalid_length) == 400

    oversized_length = (
        raw_prefix
        + b"Content-Length: 32769\r\n\r\n"
    )
    assert raw_http_status(oversized_length) == 413

    identical_lengths = (
        raw_prefix
        + f"Content-Length: {len(body_bytes)}\r\n".encode("ascii")
        + f"Content-Length: {len(body_bytes)}\r\n\r\n".encode("ascii")
        + body_bytes
    )
    assert raw_http_status(identical_lengths) == args.expected_system_status

    conflicting_lengths = (
        raw_prefix
        + f"Content-Length: {len(body_bytes)}\r\n".encode("ascii")
        + f"Content-Length: {len(body_bytes) + 1}\r\n\r\n".encode("ascii")
        + body_bytes
    )
    assert raw_http_status(conflicting_lengths) == 400

    chunked_body = (
        f"{len(body_bytes):X}\r\n".encode("ascii")
        + body_bytes
        + b"\r\n0\r\n\r\n"
    )
    transfer_encoded = (
        raw_prefix
        + b"Transfer-Encoding: chunked\r\n\r\n"
        + chunked_body
    )
    assert raw_http_status(transfer_encoded) == 400

    # Duplicate security-sensitive headers must not be merged or ambiguously
    # accepted. Hyper may reject a duplicate Host before routing (400), while
    # the gateway's explicit Host check returns 403 when it reaches the handler.
    host_line = f"Host: {GATEWAY_HOST}:{GATEWAY_PORT}\r\n".encode("ascii")
    duplicate_host = (
        raw_prefix.replace(host_line, host_line + host_line, 1)
        + f"Content-Length: {len(body_bytes)}\r\n\r\n".encode("ascii")
        + body_bytes
    )
    assert raw_http_status(duplicate_host) in (400, 403)

    duplicate_content_type = (
        raw_prefix
        + b"Content-Type: application/json\r\n"
        + f"Content-Length: {len(body_bytes)}\r\n\r\n".encode("ascii")
        + body_bytes
    )
    assert raw_http_status(duplicate_content_type) == 415

    duplicate_authorization = (
        raw_prefix
        + f"Authorization: Bearer {token}\r\n".encode("ascii")
        + f"Content-Length: {len(body_bytes)}\r\n\r\n".encode("ascii")
        + body_bytes
    )
    assert raw_http_status(duplicate_authorization) == 401

    duplicate_origin = (
        raw_prefix
        + b"Origin: https://attacker.invalid\r\n"
        + b"Origin: https://second.invalid\r\n"
        + f"Content-Length: {len(body_bytes)}\r\n\r\n".encode("ascii")
        + body_bytes
    )
    assert raw_http_status(duplicate_origin) == 403

    if args.check_connection_timeout:
        incomplete_header = (
            f"POST /v1/operations HTTP/1.1\r\n"
            f"Host: {GATEWAY_HOST}:{GATEWAY_PORT}\r\n"
        ).encode("ascii")
        elapsed = raw_connection_close_seconds(incomplete_header)
        assert 8.0 <= elapsed <= 12.5, f"connection deadline was {elapsed:.2f}s"

    load_summary = None
    if args.load_requests:
        def run_load_request(index):
            load_body = json.dumps({
                "api_version": 1,
                "request_id": f"load-{index}",
                "operation": "system_info",
            })
            started = time.monotonic()
            load_status, load_payload = request(load_body, base_headers)
            elapsed_ms = (time.monotonic() - started) * 1000
            assert load_status == 200 and load_payload.get("status") == "ok", (
                index, load_status
            )
            return elapsed_ms

        started = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.load_workers) as executor:
            latencies = list(executor.map(run_load_request, range(args.load_requests)))
        elapsed_seconds = time.monotonic() - started
        ordered = sorted(latencies)
        p50 = ordered[min(len(ordered) - 1, int(len(ordered) * 0.50))]
        p95 = ordered[min(len(ordered) - 1, int(len(ordered) * 0.95))]
        load_summary = (
            f"{args.load_requests} concurrent-client requests, "
            f"{args.load_requests / elapsed_seconds:.1f} req/s, "
            f"p50 {p50:.1f} ms, p95 {p95:.1f} ms"
        )

    # Revoke through the real CLI and verify the running gateway reloads the
    # credential store on the next request without needing a restart.
    revoked = subprocess.run(
        [release_cli(), "agent", "revoke", agent_id],
        input=f"REVOKE {agent_id}\n",
        text=True,
        capture_output=True,
        timeout=5,
        check=True,
    )
    assert "Agent revoked" in revoked.stdout
    assert request(body, base_headers)[0] == 401
    check_session_refusal(base_headers, 401, "unauthorized")

    report_results(args, load_summary)


def parse_args():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--expected-system-status", type=int, default=501)
    parser.add_argument("--expect-process-list", action="store_true")
    parser.add_argument("--check-connection-timeout", action="store_true")
    parser.add_argument("--load-requests", type=int, default=0)
    parser.add_argument("--load-workers", type=int, default=8)
    args = parser.parse_args()
    if not 0 <= args.load_requests <= 50:
        parser.error("--load-requests must be between 0 and 50 to stay within the per-agent rate limit")
    if not 1 <= args.load_workers <= 16:
        parser.error("--load-workers must be between 1 and 16")
    return args


def check_process_list(base_headers, expect_process_list):
    denied_body = json.dumps({
        "api_version": 1,
        "request_id": "smoke-ungranted",
        "operation": "process_list",
    })
    denied_status, denied_payload = request(denied_body, base_headers)
    if expect_process_list:
        assert denied_status == 200 and denied_payload["status"] == "ok", denied_status
        processes = denied_payload["data"]["processes"]
        assert isinstance(processes, list) and len(processes) <= 4096
        assert isinstance(denied_payload["data"]["truncated"], bool)
    else:
        assert denied_status == 403, denied_status
        assert denied_payload["error"]["code"] == "capability_not_granted"


def report_results(args, load_summary):
    print("Local API smoke checks passed:")
    print("- redirected CLI enrollment refused without creating credentials")
    print("- bearer token authentication")
    print("- session lookup denied without credentials, with read-only grants and after revocation")
    if args.expect_process_list:
        print("- native process-list operation and bounded response")
    else:
        print("- policy denial for an ungranted process-list capability")
    print("- loopback Host validation")
    print("- browser Origin rejection")
    print("- unauthenticated request rejection")
    print("- strict JSON Content-Type and UTF-8 charset handling")
    print("- HTTP framing: missing/invalid/oversized and conflicting lengths rejected; chunked transfer rejected")
    print("- duplicate Host, Content-Type, Authorization, and Origin headers rejected")
    if args.check_connection_timeout:
        print("- incomplete HTTP headers are closed at the connection deadline")
    print("- plaintext token absent from credential records")
    if load_summary:
        print(f"- gateway load test: {load_summary}")
    print("- immediate token revocation without gateway restart")


if __name__ == "__main__":
    main()
