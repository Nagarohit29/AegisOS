# AegisOS

**Universal AI Operating System Control Infrastructure**

AegisOS is a Windows-first, least-privilege control plane through which local and remote AI agents can request explicitly granted operating-system capabilities.

## Current status

**0.1.0 — foundation in development.** The repository contains a default-deny policy engine, a versioned JSON agent protocol, a read-only Windows adapter, and a dispatcher that binds transport-authenticated identity to policy checks and audit records. It does not yet expose an agent network server, install a Windows service, or execute system-changing operations.

## Safety model

- Agents are untrusted requesters.
- Agent identity is supplied by an authenticated transport, never trusted from request JSON.
- Capabilities are typed and denied by default.
- The policy engine decides whether a request is permitted.
- Authorization is written to the audit journal before a platform operation is called.
- The project does not provide arbitrary shell execution.
- Persistent background operation is opt-in and is not configured by this repository.
- Remote access remains disabled until an authenticated transport and identity model are implemented.
- Read-only operations are implemented before write or administrative operations.

## Workspace

- `crates/aegis-core` — capability policy, agent registration/revocation, path scope preflight, and append-only JSONL audit journal.
- `crates/aegis-protocol` — versioned JSON request/response contract; binds requests to transport-authenticated agent identity.
- `crates/aegis-windows` — on-demand, read-only Windows system and process metadata adapter.
- `crates/aegis-runtime` — dispatcher joining authenticated identity, policy, platform adapter, and authorization/execution audit phases.

## Build and test

Install the Rust stable toolchain, Visual Studio C++ build tools, and a Windows SDK for native MSVC builds.

```powershell
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The Windows adapter is compile-checked against the Windows MSVC target. Native Windows execution tests must run on a Windows host with the Windows SDK installed.

## Documentation

Project-specific planning and operational records live in the local-only `project-docs/` directory. It is intentionally excluded by this clone's local `.git/info/exclude` and must not be committed.

## Security reporting

Do not use AegisOS to control systems you do not own or administer. Report security issues privately to the project maintainer.
