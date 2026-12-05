# AegisOS

**Universal AI Operating System Control Infrastructure**

AegisOS is a Windows-first, least-privilege control plane through which local and remote AI agents can request explicitly granted operating-system capabilities.

## Current status

**0.1.0 â€” local Windows control foundation in development.** The repository contains a default-deny policy engine, a versioned JSON agent protocol, an on-demand read-only Windows adapter, a broker-owned authenticated audit journal, a local loopback HTTP gateway, and a CLI for agent enrollment/revocation plus local preview approvals. A same-volume, user-approved mutation coordinator now exists behind an explicit development/administrative gate; the installed/default path remains disabled.

The gateway is a foreground process only. The AegisOS audit broker Windows service is installed under NT SERVICE\AegisAuditBroker with Manual (demand-start) startup; it is currently running for local testing but will not start automatically after reboot. No firewall rule or remote listener is installed or enabled.

## Safety model

- Agents are untrusted requesters.
- Agent identity is supplied by a bearer token authenticated by the local gateway, never trusted from request JSON.
- Capabilities are typed and denied by default.
- Authorization is committed by the separate audit broker before a platform operation is called.
- The broker owns a DPAPI user-scope protected HMAC-SHA-256 key, authenticated checkpoint, append-intent recovery protocol, and bounded journal segments.
- The broker serializes writers with an OS-level exclusive lock and verifies the active segment before each append; the full archive is verified at broker startup.
- The local named pipe is restricted to the configured interactive-user SID and SYSTEM, and explicitly rejects remote clients. Its protocol exposes append only.
- If the broker is unavailable or audit persistence fails, the gateway fails closed and does not invoke the platform operation.
- No arbitrary shell execution, process termination, or administrative operation is exposed. Filesystem mutation is not available through the default enrollment or installed-service path; the development coordinator only permits exact, user-approved, same-volume user-space transactions.
- The gateway binds to IPv4 loopback only, uses a Tokio current-thread runtime, dispatches one connection at a time, rejects browser Origin headers, validates Host, limits request bodies, and applies per-agent/global rate limits.
- Remote access remains disabled.
- The audit broker service is installed but configured for Manual startup. The gateway itself remains foreground-only; no automatic startup task or automatic service startup is configured.

## Workspace

- `crates/aegis-core` â€” capability policy, agent registration/revocation, path scope preflight, and append-only JSONL audit journal.
- `crates/aegis-protocol` â€” versioned JSON request/response contract; binds requests to transport-authenticated agent identity.
- `crates/aegis-windows` â€” on-demand, read-only Windows system, process, approved-root file metadata, and filesystem-preview adapter.
- `crates/aegis-runtime` â€” dispatcher, credential store, crash-safe local approval store, loopback HTTP gateway, and CLI binaries.
- `crates/aegis-audit` â€” HMAC audit store, DPAPI key protection, authenticated named-pipe client/server, and Windows service binary.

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
cargo run -p aegis-runtime --bin aegisctl -- approval issue [--preview-file <path>]
cargo run -p aegis-runtime --bin aegisctl -- approval list
cargo run -p aegis-runtime --bin aegisctl -- approval revoke <approval-id>
```

For isolated development, start the broker in console mode under the current user, using a test-only data directory and the current Windows SID:

```powershell
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
cargo run -p aegis-audit --bin aegis-audit-broker -- --console --data-dir "$env:TEMP\AegisOS-Audit-Test" --client-sid $sid
```

In a second terminal, start the local gateway:

```powershell
cargo run -p aegis-runtime --bin aegis-agentd -- --port 37651
```

The gateway listens only on `127.0.0.1` and refuses to start if the audit broker pipe is unavailable. Console broker mode is for development/testing only; its data directory is not protected from the current user.

For machine installation, first build release binaries and run `scripts\\install_audit_broker.ps1` from elevated PowerShell. It installs a manual-start Windows service under `NT SERVICE\\AegisAuditBroker`, copies the broker into protected Program Files, and creates service-only audit data ACLs under ProgramData. Use `scripts\\manage_audit_broker.ps1 -Action Start|Stop|Restart|Status` for service lifecycle. The installer registers the service as Manual and does not start it. The service was started explicitly for local validation. No automatic startup, firewall rule, or remote access was configured.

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

Other currently granted operations: `process_list`, read-only `file_metadata`, and read-only `filesystem_preview`. File metadata and preview enrollment require one or more existing absolute directories as explicit approved roots. Preview accepts create, replace, move, and delete intents but only reports eligibility, conflicts, protected-OS approval level, and a plan hash; it never changes files. The default enrollment and installed-service path still expose no writes, shell execution, process termination, or administrative operations. A development-only mutation coordinator can consume a one-use, exact-plan approval after local preview, but only when explicitly constructed with the enabled execution gate; the installed/default path remains disabled. The local `aegisctl approval issue` flow displays the agent, user SID, paths, identities, conflict, scope, protected-OS level, and expiry; the approval secret is not an HTTP field and is never placed in agent logs or audit records. A saved JSON response from `filesystem_preview` can be passed with `--preview-file`; the CLI consumes its embedded receipt rather than requiring the paths to be retyped.

### Development-only filesystem mutation execution

The mutation path is intentionally separate from the default gateway and installed-service construction. The local workflow is: obtain a `filesystem_preview` receipt; inspect the exact paths, identities, approved roots, conflict result, protected-OS level, scope, and expiry; issue a one-use approval with `aegisctl approval issue [--preview-file <path>]`; activate it locally with `aegisctl approval activate <approval-id>`; then invoke the explicit execution coordinator with only the short-lived session ID and, when applicable, a staged artifact ID. The approval secret never crosses the agent HTTP boundary and is not written to logs or audit records.

Only same-volume regular files in the approved user-space scope are eligible. Create/replace uses a private bounded staging area; move and delete do not accept staged content. Delete is quarantine-first and can be restored locally with `aegisctl quarantine restore <operation-id>`; the executor has no permanent-purge operation. The coordinator fails closed on stale or mismatched plans, conflicts, audit unavailability, invalid sessions, busy scheduling, or deadline expiry. Stable outcomes include `mutation_disabled`, `approval_session_invalid`, `mutation_conflict`, `mutation_recovery_needed`, `mutation_audit_unavailable`, `mutation_busy`, `mutation_deadline_exceeded`, and `mutation_succeeded`.

Broader-user-file access, protected OS paths, cross-volume operations, registry/boot/driver/service/firewall/UAC/ACL changes, shell execution, and process termination are denied or out of scope. The installed broker remains Manual-start and unchanged; enabling this coordinator for production requires a separate explicit rollout decision and an installed-service smoke/replacement test.

Credential records are stored under `%LOCALAPPDATA%\AegisOS\agents` on Windows. Only SHA-256 digests of random 256-bit tokens are persisted; plaintext tokens are displayed once during enrollment. Local preview approvals are stored separately under `%LOCALAPPDATA%\AegisOS\approvals`; approval secrets are displayed once and never persisted. The gateway reloads the credential store on each request so revocation takes effect without a restart.

Initial limits: 32 KiB request body, 8 KiB header buffer, 10-second connection deadline, 64 enrolled agents maximum, 60 requests/minute per agent, and 600 requests/minute globally. Browser-originated requests are rejected.

## Build and test

Install the Rust stable toolchain, Visual Studio C++ build tools, and a Windows SDK for native MSVC builds.

```powershell
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

For repeatable native Windows verification (MSVC environment discovery, formatting, check, tests, Clippy, release build, metadata, diff validation, and local-doc exclusion), run:

```powershell
.\scripts\verify_windows.ps1
```

The verification script also parses the broker installer/service-control/smoke/soak PowerShell scripts. If the installed AegisAuditBroker service is running, it runs scripts/smoke_installed_broker.ps1 against that service; otherwise it runs scripts/smoke_windows_stack.ps1 with an isolated console-mode broker. Both paths verify denied and granted capabilities and run the Python API smoke suite. Python 3.13.17 is installed in user scope on the validated Windows host; the smoke test uses only the Python standard library. It checks live gateway authentication, system information, process enumeration, capability denial, credential revocation, strict JSON media types, malformed HTTP framing (missing/invalid/oversized/conflicting Content-Length and chunked-transfer rejection), duplicate Host/Content-Type/Authorization/Origin rejection, and the 10-second incomplete-header connection deadline.

For a three-minute sustained run with ten isolated test agents against the installed service, run scripts/soak_installed_broker.ps1. It paces 40 requests per agent per minute (400 requests/minute total), samples broker/gateway CPU and memory every five seconds, and leaves the installed Manual-start service running. Resource samples are saved locally under project-docs/. For isolated console-mode development, scripts/soak_windows_stack.ps1 remains available.

Native Windows verification is performed with Visual Studio 2022 and Windows SDK 10.0.26100.0. The suite includes HMAC/checkpoint tamper tests, append-intent crash recovery, bounded segment rotation, Windows DPAPI and named-pipe integration with 80 concurrent append requests, gateway HTTP framing/authentication checks, and Windows adapter tests. `scripts\\smoke_windows_stack.ps1` runs the broker and gateway together in isolated temporary directories, then runs the live API smoke test. The smoke script supports --expected-system-status 200 and --expect-process-list for a Windows agent enrolled with both read-only capabilities; its defaults retain the Linux/WSL unsupported-platform check.

## Documentation

Project-specific planning and operational records live in the local-only `project-docs/` directory. It is intentionally excluded by this clone's local `.git/info/exclude` and must not be committed.

## Security reporting

Do not use AegisOS to control systems you do not own or administer. Report security issues privately to the project maintainer.


### Audit journal integrity and concurrency

The production audit path is now owned by `aegis-audit-broker`, not by the gateway. Records use HMAC-SHA-256 with domain separation and a monotonic sequence/segment chain. The HMAC key is protected with DPAPI CurrentUser scope under the broker's virtual service identity. The broker's data directory ACL denies modification by the interactive gateway user; the named-pipe ACL allows only that configured user and SYSTEM, and remote pipe clients are rejected.

Append uses a two-phase protocol: first persist an authenticated pending intent in the trusted checkpoint, then append and flush the record, then atomically advance the committed checkpoint. On restart, a complete record with a matching pending intent is promoted; a partial write is truncated to the previous committed offset; bytes beyond the trusted offset without a pending intent fail closed. Segment size is bounded (default 1,024 records); the active segment is authenticated before each append and the archive is fully verified at startup.

This protects against ordinary unprivileged processes running as the interactive gateway user, assuming the service identity and ProgramData ACLs remain intact. Local administrators, SYSTEM, compromise of the broker identity, and rollback of the entire protected host state remain outside the local threat boundary; stronger protection against those threats requires an independently administered remote append-only/WORM checkpoint. The legacy unkeyed `AuditJournal` remains in `aegis-core` for compatibility/tests but is no longer the runtime gateway audit sink.
