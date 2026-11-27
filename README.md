# AegisOS

**Universal AI Operating System Control Infrastructure**

AegisOS is a Windows-first, least-privilege control plane through which local and remote AI agents can request explicitly granted operating-system capabilities.

## Current status

**0.1.0 — local Windows control foundation in development.** The repository contains a default-deny policy engine, a versioned JSON agent protocol, an on-demand read-only Windows adapter, a policy/audit dispatcher, a local loopback HTTP gateway, and a CLI for agent enrollment/revocation.

The gateway is a foreground process only. No Windows service, auto-start entry, firewall rule, or remote listener is installed or enabled.

## Safety model

- Agents are untrusted requesters.
- Agent identity is supplied by a bearer token authenticated by the local gateway, never trusted from request JSON.
- Capabilities are typed and denied by default.
- Authorization is written to the audit journal before a platform operation is called.
- If authorization logging fails, the platform operation is not invoked.
- No arbitrary shell execution, file writes, process termination, or administrative operation is exposed.
- The gateway binds to IPv4 loopback only, uses a Tokio current-thread runtime, dispatches one connection at a time, rejects browser Origin headers, validates Host, limits request bodies, and applies per-agent/global rate limits.
- Remote access remains disabled.
- Persistent background operation is opt-in and is not configured by this repository.

## Workspace

- `crates/aegis-core` — capability policy, agent registration/revocation, path scope preflight, and append-only JSONL audit journal.
- `crates/aegis-protocol` — versioned JSON request/response contract; binds requests to transport-authenticated agent identity.
- `crates/aegis-windows` — on-demand, read-only Windows system and process metadata adapter.
- `crates/aegis-runtime` — dispatcher, credential store, loopback HTTP gateway, and CLI binaries.

## Local development

Build the binaries:

```powershell
cargo build --workspace --bins
```

Enroll a local agent (interactive; token is shown once):

```powershell
cargo run -p aegis-runtime --bin aegisctl -- agent create
cargo run -p aegis-runtime --bin aegisctl -- agent list
cargo run -p aegis-runtime --bin aegisctl -- agent revoke <agent-id>
```

Start the local gateway manually:

```powershell
cargo run -p aegis-runtime --bin aegis-agentd -- --port 37651
```

The gateway listens only on `127.0.0.1`. Stop it with Ctrl+C. It is not installed as a Windows service and does not start automatically.

## Agent API

Send `POST http://127.0.0.1:37651/v1/operations` with headers:

```http
Content-Type: application/json
Authorization: Bearer <agent-token>
```

Example system information request:

```json
{
  "api_version": 1,
  "request_id": "req-001",
  "operation": "system_info"
}
```

Other currently granted operation: `process_list`. Agents are enrolled with explicit read-only capability grants. File metadata, writes, shell execution, process termination, and administrative operations are not currently available.

Credential records are stored under `%LOCALAPPDATA%\AegisOS\agents` on Windows. Only SHA-256 digests of random 256-bit tokens are persisted; plaintext tokens are displayed once during enrollment. The gateway reloads this small store on each request so revocation takes effect without a restart.

Initial limits: 32 KiB request body, 8 KiB header buffer, 10-second connection deadline, 64 enrolled agents maximum, 60 requests/minute per agent, and 600 requests/minute globally. Browser-originated requests are rejected.

## Build and test

Install the Rust stable toolchain, Visual Studio C++ build tools, and a Windows SDK for native MSVC builds.

```powershell
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Native Windows verification has been completed on Windows 11 with Visual Studio 2022 and Windows SDK 10.0.26100.0: workspace checks, the full native test suite (including Windows adapter tests), Clippy with warnings denied, and optimized release binaries all pass. The local API smoke test also exercises live Windows system information and process enumeration. Installer packaging remains future work. The smoke script supports --expected-system-status 200 and --expect-process-list for a Windows agent enrolled with both read-only capabilities; its defaults retain the Linux/WSL unsupported-platform check.

## Documentation

Project-specific planning and operational records live in the local-only `project-docs/` directory. It is intentionally excluded by this clone's local `.git/info/exclude` and must not be committed.

## Security reporting

Do not use AegisOS to control systems you do not own or administer. Report security issues privately to the project maintainer.
