#!/usr/bin/env python3
"""Local AegisOS gateway smoke test; Python standard library only."""

import argparse
import json
import os
import re
import subprocess
import urllib.error
import urllib.request
from pathlib import Path


def request(url, body, headers):
    req = urllib.request.Request(url, data=body.encode("utf-8"), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=3) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        payload = error.read().decode("utf-8")
        return error.code, json.loads(payload)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--token-output", required=True, type=Path)
    parser.add_argument("--store-dir", required=True, type=Path)
    parser.add_argument("--cli", required=True, type=Path)
    parser.add_argument("--port", type=int, default=37651)
    parser.add_argument("--expected-system-status", type=int, default=501)
    parser.add_argument("--expect-process-list", action="store_true")
    args = parser.parse_args()

    enrollment_output = args.token_output.read_text()
    token = next(
        (line.strip() for line in enrollment_output.splitlines()
         if re.fullmatch(r"[0-9a-f]{64}", line.strip())),
        None,
    )
    agent_id_match = re.search(r"^\s*ID:\s*([0-9a-f]{32})\s*$", enrollment_output, re.MULTILINE)
    assert token and agent_id_match, "enrollment output must contain an agent ID and one-time token"
    agent_id = agent_id_match.group(1)

    for record in args.store_dir.glob("*.json"):
        assert token not in record.read_text(), "plaintext token was persisted"

    url = f"http://127.0.0.1:{args.port}/v1/operations"
    body = json.dumps({
        "api_version": 1,
        "request_id": "smoke-system-info",
        "operation": "system_info",
    })
    base_headers = {
        "Host": f"127.0.0.1:{args.port}",
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
    }

    status, payload = request(url, body, base_headers)
    assert status == args.expected_system_status, (status, payload)
    if status == 501:
        assert payload["error"]["code"] == "unsupported_platform"
    else:
        assert payload["status"] == "ok" and isinstance(payload.get("data"), dict), payload

    denied_body = json.dumps({
        "api_version": 1,
        "request_id": "smoke-ungranted",
        "operation": "process_list",
    })
    denied_status, denied_payload = request(url, denied_body, base_headers)
    if args.expect_process_list:
        assert denied_status == 200 and denied_payload["status"] == "ok", (denied_status, denied_payload)
        processes = denied_payload["data"]["processes"]
        assert isinstance(processes, list) and len(processes) <= 4096
        assert isinstance(denied_payload["data"]["truncated"], bool)
    else:
        assert denied_status == 403, (denied_status, denied_payload)
        assert denied_payload["error"]["code"] == "capability_not_granted"

    bad_host = dict(base_headers)
    bad_host["Host"] = f"attacker.invalid:{args.port}"
    assert request(url, body, bad_host)[0] == 403

    browser_origin = dict(base_headers)
    browser_origin["Origin"] = "https://attacker.invalid"
    assert request(url, body, browser_origin)[0] == 403

    no_auth = dict(base_headers)
    no_auth.pop("Authorization")
    assert request(url, body, no_auth)[0] == 401

    # Revoke through the real CLI and verify the running gateway reloads the
    # credential store on the next request without needing a restart.
    env = os.environ.copy()
    if os.name == "nt":
        env["LOCALAPPDATA"] = str(args.store_dir.parent.parent)
    else:
        env["XDG_DATA_HOME"] = str(args.store_dir.parent.parent)
    revoked = subprocess.run(
        [str(args.cli), "agent", "revoke", agent_id],
        input=f"REVOKE {agent_id}\n",
        text=True,
        capture_output=True,
        env=env,
        timeout=5,
        check=True,
    )
    assert "Agent revoked" in revoked.stdout
    assert request(url, body, base_headers)[0] == 401

    print("Local API smoke checks passed:")
    print("- bearer token authentication")
    if args.expect_process_list:
        print("- native process-list operation and bounded response")
    else:
        print("- policy denial for an ungranted process-list capability")
    print("- loopback Host validation")
    print("- browser Origin rejection")
    print("- unauthenticated request rejection")
    print("- plaintext token absent from credential records")
    print("- immediate token revocation without gateway restart")


if __name__ == "__main__":
    main()
