"""Isolated gateway fixtures. Never enroll against the user's agent store."""

import hashlib
import json
import os
import re
import secrets
import stat
import tempfile
from http.client import HTTPConnection
from pathlib import Path

# The isolated PowerShell test runners start the gateway on this endpoint.
GATEWAY_HOST = "127.0.0.1"
GATEWAY_PORT = 37652


def require_plain_path(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or (
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ValueError("links and reparse points are not allowed in test paths")


def isolated_store():
    key = "LOCALAPPDATA" if os.name == "nt" else "XDG_DATA_HOME"
    local = Path(os.environ.get(key, ""))
    root = local.parent
    if (not local.is_absolute() or local.name != "Local"
            or not re.fullmatch(r"AegisOS-GatewayTest-[0-9a-f]{32}", root.name)
            or root.parent != Path(tempfile.gettempdir())):
        raise ValueError("gateway tests require an isolated temporary profile")
    store = local / "AegisOS" / "agents"
    for path in (root, local, store.parent, store):
        require_plain_path(path)
    if not store.is_dir() or any(store.iterdir()):
        raise ValueError("expected the gateway's empty temporary agent directory")
    return store


def test_agents(count, *, process_list=False):
    """Mirror AgentRecord on disk. A schema change must fail live authentication."""
    if count not in (1, 10) or (process_list and count != 1):
        raise ValueError("unexpected gateway test profile")
    store = isolated_store()
    capabilities = ["system_info_read"]
    if process_list:
        capabilities.append("process_list_read")
    agents = []
    for index in range(count):
        agent_id = secrets.token_hex(16)
        token = secrets.token_bytes(32)
        record = {
            "id": agent_id,
            "name": f"Gateway test {index + 1}",
            "enabled": True,
            "capabilities": capabilities,
            "filesystem_roots": [],
            "token_hash_hex": hashlib.sha256(token).hexdigest(),
        }
        # Never replace an existing record. No requests start until all are closed.
        with (store / f"{agent_id}.json").open("x", encoding="ascii") as output:
            json.dump(record, output)
        agents.append((agent_id, token.hex()))
    for record_path in store.iterdir():
        require_plain_path(record_path)
        contents = record_path.read_text(encoding="ascii")
        if any(token in contents for _, token in agents):
            raise RuntimeError("plaintext test credential in agent store")
    return agents


def request(body, headers, timeout=3):
    """Connect directly to loopback without proxy discovery or redirect handling."""
    connection = HTTPConnection(GATEWAY_HOST, GATEWAY_PORT, timeout=timeout)
    try:
        connection.request("POST", "/v1/operations", body.encode("utf-8"), headers)
        with connection.getresponse() as response:
            if 300 <= response.status < 400:
                raise RuntimeError("unexpected gateway redirect")
            return response.status, json.loads(response.read().decode("utf-8"))
    finally:
        connection.close()
