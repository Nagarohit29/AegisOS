# AegisOS

**Universal AI Operating System Control Infrastructure**

AegisOS is a Windows-first, least-privilege control plane through which local and remote AI agents can request explicitly granted operating-system capabilities.

## Current status

**0.1.0 — foundation in development.** The initial crate implements policy primitives and an audit journal. It does not yet expose an agent network API, install a Windows service, or execute OS-changing operations.

## Safety model

- Agents are untrusted requesters.
- Capabilities are typed and denied by default.
- The policy engine decides whether a request is permitted.
- The core does not provide arbitrary shell execution.
- Persistent background operation is opt-in and is not configured by this repository setup.
- Remote access is disabled until an authenticated transport and identity model are implemented.
- Read-only operations are implemented before write or administrative operations.

## Workspace

- `crates/aegis-core` — policy, request types, path scope checks, and audit journal.

## Build

Install the Rust stable toolchain and the Windows C++ build prerequisites for the MSVC target, then run:

```powershell
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo test --workspace
```

## Documentation

Project-specific planning and operational records live in the local-only `project-docs/` directory. It is intentionally excluded by this clone's local `.git/info/exclude` and must not be committed.

## Security reporting

Do not use AegisOS to control systems you do not own or administer. Report security issues privately to the project maintainer.
