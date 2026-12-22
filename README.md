# AegisOS

**Universal AI Operating System Control Infrastructure**

AegisOS is a Windows-first, least-privilege control plane through which local and remote AI agents can request explicitly granted operating-system capabilities.

## Current status

**0.1.0 is a local Windows control foundation in development.** The repository contains a default-deny policy engine, a versioned JSON agent protocol, an on-demand read-only Windows adapter, a broker-owned authenticated audit journal, a local loopback HTTP gateway and a CLI for enrolling and revoking agents and managing existing approvals. The default gateway and installed service keep file mutation disabled.

The gateway is a foreground process only. For local testing, the audit broker must be available. The installed service uses the NT SERVICE\AegisAuditBroker account with Manual (demand-start) startup. No firewall rule or remote listener is installed or enabled.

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
- The gateway binds to IPv4 loopback only. It handles up to 16 connections on a Tokio current-thread runtime, rejects browser Origin headers, validates Host, limits request bodies, and shares per-agent and global rate limits across connections.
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

Both Windows broker installers require a fresh broker data directory under the system ProgramData folder. They leave existing broker data untouched and stop if the shared AegisOS parent is a reparse point, has an untrusted owner, or allows untrusted changes. Inspect any existing installation and preserve its audit history before reinstalling.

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

Agents can also request `process_list`, `file_metadata` and `filesystem_preview` when granted the corresponding read-only capabilities. File metadata and preview require explicit, existing absolute directory roots. Preview reports eligibility, conflicts, the protected-OS approval level and a plan hash for a create, replace, move or delete request. It leaves files unchanged.

**An eligible preview does not enable execution.** The default gateway uses the audit broker but leaves the approval store and `AegisOS.Control.v1` activation pipe unopened. Enrollment rejects the `FileMutation` capability. In this build, `aegisctl approval issue` (including `--preview-file`) and legacy `approval activate` return an error before reading a preview file, prompting for a secret or changing approval state. Use `approval list` to inspect existing records and `approval revoke <approval-id>` to invalidate one.

### Development-only filesystem mutation execution

Only an explicitly constructed development coordinator can execute an approved plan. A one-use approval binds the agent, user, plan and scope. The approval secret stays outside the agent HTTP protocol. A session ID is a separate credential. The default gateway has no approval sessions to distribute. For `GET /v1/approval-session`, it returns HTTP 401 without valid credentials and HTTP 403 to authenticated read-only agents.

Only same-volume regular files in the approved user-space scope are eligible. Create/replace uses a private bounded staging area; move and delete do not accept staged content. Delete is quarantine-first and can be restored locally with `aegisctl quarantine restore <operation-id>`; the executor has no permanent-purge operation. The coordinator fails closed on stale or mismatched plans, conflicts, audit unavailability, invalid sessions, busy scheduling, or deadline expiry. Stable outcomes include `mutation_disabled`, `approval_session_invalid`, `mutation_conflict`, `mutation_recovery_needed`, `mutation_audit_unavailable`, `mutation_busy`, `mutation_deadline_exceeded`, and `mutation_succeeded`.

**Replacement is off by default, even for the development coordinator.** The opt-in Windows experiment uses [Transactional NTFS](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createfiletransactedw) (TxF). Microsoft recommends alternatives and warns that future Windows versions may lack TxF. Run the experiment only in disposable folders on local NTFS. It has no fallback to an overwriting rename.

On a Windows host that supports TxF and allows the test process to create hard links and edit its own test files' DACLs, run the replacement regressions with the following command.

```powershell
cargo test --locked --lib -p aegis-runtime -p aegis-windows --features aegis-runtime/experimental-txf replace
```

The public preview remains metadata-only. Before issuing an approval, the trusted local caller reserves a pending ID, stages the bytes for that ID, and calls `bind_local_replacement`. This binds the destination identity, last-write time, current contents and access rules to the approval, along with the staged file's ID, size and SHA-256. An old or incomplete approval cannot authorize replacement. A changed version requires a fresh review.

The adapter pins the directories under the approved root and checks both files again on exclusive transaction handles. Only the original file's unnamed data stream is rewritten. Its owner, group, discretionary access control list (DACL), inheritance flags and mandatory label are compared before and after commit. The experiment does not certify custom auditing policy or effective access for all Windows identities. It rejects read-only targets, non-regular files, reparse points, named-stream paths, multiple hard links and payloads or targets above 256 MiB. A successful transaction consumes only the approved payload. Cleanup checks the original file identity before discarding abandoned staging data. A missing file or a reused name cannot authorize a deletion. Treat `mutation_recovery_needed` as a request to inspect the file, staging and transaction record before further action. Never replay an uncertain write.

Broader-user-file access, protected OS paths, cross-volume operations, registry/boot/driver/service/firewall/UAC/ACL changes, shell execution, and process termination are denied or out of scope. The installed broker remains Manual-start and unchanged; enabling this coordinator for production requires a separate explicit rollout decision and an installed-service smoke/replacement test.

Windows stores agent records under `%LOCALAPPDATA%\AegisOS\agents`. Interactive enrollment displays a random 256-bit token once and stores its SHA-256 digest. The separate `%LOCALAPPDATA%\AegisOS\approvals` store holds approval bindings and secret hashes. Lost secrets cannot be recovered. Changing an action, path, scope, protected-OS status, lifetime or secret requires revocation and a new approval.

Initial limits: 32 KiB request body, 8 KiB header buffer, 10-second connection deadline, 64 enrolled agents maximum, 60 requests/minute per agent, and 600 requests/minute globally. Browser-originated requests are rejected.

### Managed document pilot

The optional `managed-workspace` feature is a trusted library interface for isolated Windows tests. The normal service and gateway do not instantiate it. Version 1 remains the only public contract and omitted versions stay on version 1. Default builds exclude SQLite and the separate managed journal. Use a fixed local volume, a private trusted parent and a new schema 3 store. Startup refuses earlier test schemas. There is no automatic upgrade or reset.

#### Separate service identities

Use `ManagedBroker::start_isolated` with a workspace ID and two distinct Windows virtual service account SIDs supplied by a trusted administrator. The audit service owns its journal, DPAPI key and first local pipe instance. The coordinator checks the pipe owner before sending a typed request. The auditor checks the identity attached to the received message. Only the coordinator has access to document bytes, approvals and agent credentials. Both identities require read-only access to their executable and configuration. Keep their writable directories separate and inaccessible to the other role.

The hosted Windows job installs a disposable example under two test accounts, checks access denials, imports and exports a synthetic document, restarts the services and recovers a copy. It removes the service registrations and discards the VM. The example constructs a synthetic session and automatically approves only its own fixed fixture. Never deploy this example as an operator or an interactive service. The older child-process harness still exercises interruption recovery under one account. It cannot initiate file transfers or backups.

#### Approval and transfer rules

1. Authenticate an enrolled agent and a user session. Explicitly agree on contract 2. Issue an expiring grant for one document and action. File grants also name a slot. Changing a grant increments its revision. A read token alone cannot modify or export anything.
2. Use `review` for byte copies or `review_transfer` for files. Only a trusted operator may call `approve` after checking the exact review. The resulting one-use approval binds the workspace, session, user, agent, document, action, generation, policy revision, content digest and operation ID. Documents are limited to 1 MiB.
3. For `ImportFile`, an operator stages a regular single-link file in `managed-v2/inbox/in-<slot>.bin`. The coordinator checks file identity and bytes again at use. Import creates a managed copy and leaves the source untouched. A version restore adds a generation.
4. For `Export`, obtain a separate grant and approval for the current generation. The destination is `managed-v2/outbox/out-<slot>.bin`. Slots accept 1 to 48 lowercase ASCII letters, digits or hyphens. No caller supplies a filesystem path. Export reserves the operation and approval in SQLite before a no-overwrite move. The receipt binds the staged file identity. An export leaves the document generation unchanged.
5. Call `transfer` once. On uncertainty use authenticated `status` and trusted `reconcile`. Recovery never repeats a file publication. It verifies the journal outcome or checks the exact stage and output. A confirmed cancellation consumes the reservation. Use a fresh operation, slot and approval for a later export. Missing evidence leaves the operation pending and blocks further changes to the document. A completed receipt is historical evidence. It does not promise that an operator has left the file in place.

#### Backup and recovery

- `backup` uses SQLite's online backup API and requires a current independent audit service and no pending deliveries. It checks the history, disables grants in the snapshot and returns a checkpoint containing the workspace ID, schema, database digest and journal position. Retain the latest checkpoint separately under independent administration. The backup contains plaintext managed documents. Protect it as sensitive data.
- Stop the old coordinator before cutover. Use `restore_isolated` with the independently retained checkpoint and a fresh destination. The original is left intact. The audit journal must still match the checkpoint exactly. Damaged, stale and mismatched snapshots are refused. Reopen and verify the restored document history before issuing fresh grants. No input, output, credential or approval directories are copied.
- This handles coordinator database recovery while the original audit service remains available. Recovery from a lost journal, automatic external checkpoint custody, older-schema migration and coordinated rollback detection during ordinary startup remain outside the pilot. Live user file access, a real approval UI, oldest supported Windows testing and physical power-loss tests are still required before rollout.

Run `cargo test --locked -p aegis-mutation-broker --features managed-workspace --lib workspace::` with Rust 1.89 or later and a C compiler. On Windows, `./scripts/test_managed_workspace.ps1` builds the isolated audit child and interrupts it at two acknowledgement boundaries. The two-service test runs only in the disposable GitHub-hosted Windows job.

Implementation references include [Microsoft's named pipe access rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights), [GetSecurityInfo](https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-getsecurityinfo), [Windows service user accounts](https://learn.microsoft.com/en-us/windows/win32/services/service-user-accounts) and the [SQLite online backup API](https://www.sqlite.org/backup.html).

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

The smoke and soak runners use a temporary profile and the dedicated test endpoint `127.0.0.1:37652`. The runners verify listener ownership before sending requests. The Python clients no longer accept a custom port, URL, credential path or executable. For offline checks, run `python -E -s -B scripts/test_gateway_clients.py` and `./scripts/test_gateway_runners.ps1` from the repository root.

For a three-minute sustained run with ten isolated test agents against the installed service, run scripts/soak_installed_broker.ps1. It paces 40 requests per agent per minute (400 requests/minute total), samples broker/gateway CPU and memory every five seconds, and leaves the installed Manual-start service running. Resource samples are saved locally under project-docs/. For isolated console-mode development, scripts/soak_windows_stack.ps1 remains available.

Native Windows verification is performed with Visual Studio 2022 and Windows SDK 10.0.26100.0. The suite includes HMAC/checkpoint tamper tests, append-intent crash recovery, bounded segment rotation, Windows DPAPI and named-pipe integration with 80 concurrent append requests, gateway HTTP framing/authentication checks, and Windows adapter tests. `scripts\\smoke_windows_stack.ps1` runs the broker and gateway together in isolated temporary directories, then runs the live API smoke test. The smoke script supports --expected-system-status 200 and --expect-process-list for a Windows agent enrolled with both read-only capabilities; its defaults retain the Linux/WSL unsupported-platform check.

### Gateway recovery and request parsing

The installed-service CI job runs on a disposable GitHub-hosted Windows machine. It installs a fresh manual-start audit service, verifies the executable against the default release build and runs the gateway smoke suite before and after a service restart. With the service stopped, the job switches to the broker built from pinned revision `96be5ad`, then restores the saved current executable. Each version must pass the smoke suite and extend the same journal. The test checks the executable and backup hashes, program and data permissions, protected key, checkpoint and original journal bytes. It reopens the final history under the service identity before stopping the service.

This is a compatibility test for a fresh, isolated installation. It refuses an existing service and never installs the mutation broker. The separate console test below does not require installation.

On an isolated Windows host with release binaries and the default audit pipe free, run `./scripts/smoke_windows_stack.ps1 -CheckRecovery`. The test waits for HTTP 100 Continue on ten pending reads, stops its own console broker and requires ten HTTP 503 replies without data within a shared three-second window. Gateway requests retry a missing or busy audit pipe for up to 100 ms per open. Startup and other audit clients retain their five-second connection window. No append is replayed. It restarts the broker against the same journal, checks that the original gateway can serve another read, and verifies four committed audit records for the two successful reads. It never stops an installed service.

Run `cargo test --locked -p aegis-runtime --lib http_server::route_tests` for the in-process gateway suite. Its deterministic parser tests exercise every single-byte substitution and truncation of a sample read, mismatched lengths, and the 32 KiB body limit. Generated inputs are never sent to the live gateway.

### Gateway concurrency

When a client sends an unauthorized request in pieces, the gateway sends the denial immediately. It then discards up to 32 KiB of trailing bytes for at most 200 ms within the existing connection deadline. This [staged close](https://www.rfc-editor.org/rfc/rfc9112.html#section-9.6) keeps a late body from erasing a denial on Windows. No additional request is dispatched.

The gateway keeps network I/O responsive while a client sends its request or the audit broker is busy. At 16 connections it waits for a slot before accepting another socket. Each accepted connection has a ten-second deadline. A single blocking worker at a time handles dispatch so the two audit events for a read stay together. The worker authenticates the same agent again and reloads its grants before dispatch. Each request counts once against the rate limits. Once an authenticated request body is complete, the gateway allows up to 2.5 seconds to acquire the dispatch slot, within the original connection deadline. A read that cannot acquire it receives [HTTP 503](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.6.4) with `dispatch_busy` and no result data. It still counts against rate limits. The gateway drops the queued request before creating a worker. It never replays the request after capacity returns.

The first agent directory lookup uses one independent blocking slot. The socket thread can handle other connections and timers while that lookup waits on storage. The worker keeps its slot through cancellation so abandoned reads cannot accumulate. No grant is cached. An expired lookup cannot dispatch a request. The existing worker still checks the same agent and reads the current grants again before dispatch. Diagnostic builds report the wait for the lookup worker and the time spent authenticating separately, without request or credential fields.

Ready requests can finish before earlier arrivals. The gateway keeps authorization, execution and completion together. The queue limit leaves room to report overload to a three-second client. It does not bound total latency. Network delays, slow request bodies and work already in progress can still exceed a client's timeout. The smoke test requires each load request to succeed within the original timeout. A busy response fails that test.

The v1 audit broker keeps one local pipe instance and waits for Windows to signal connection, read and write completion. It disconnects each client after the response and acknowledgement. A stalled peer still has a five-second limit per I/O phase. Shutdown checks the stop flag at most 50 ms apart during pending I/O, requests cancellation and waits for completion before releasing buffers. Disk writes and cancellation itself can take longer. This follows Microsoft's [overlapped pipe example](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-server-using-overlapped-i-o), [GetOverlappedResultEx requirements](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-getoverlappedresultex) and [cancellation rules](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex). The event log format, per-append durability barriers and v1 client remain unchanged. A rolled-back broker retains its own polling delays.

On each Windows client build under test, record the OS and build number, run `cargo test --locked -p aegis-audit --lib --test windows_pipe` and run the isolated smoke and recovery checks. The pipe tests cover fragmented messages, interrupted acknowledgements, a stalled client, concurrent writers, shutdown and storage failure. The integration tests reopen their temporary archives to verify committed sequences. A Windows Server CI result does not establish Windows 10 or Windows 11 desktop compatibility.

On an isolated Windows host with release binaries and the default audit pipe free, run `./scripts/soak_windows_stack.ps1 -ConcurrencySweep`. The runner refuses to start if the installed broker owns that pipe. The standard CI run remains three minutes at 450 requests per minute.

The sweep sends 550 read-only system information requests per minute for six minutes. Ten temporary agents start requests in groups of 1, 5, 10, 10, 5 and 1 across successive minutes. Compare the two single-request minutes to see whether latency returns to its starting level. Each minute reports the group size, peak number of overlapping successful requests and p50 and p95 response times. Timing starts after each group is released.

Every successful reply must match its request ID. The isolated runner verifies the archive and expects two records per request, for 6,600 records in the sweep.

### Windows soak timings

The hosted Windows job runs the audit append benchmark twice, first in the default Windows temporary directory and then in GitHub's job temporary directory. Compare `append_ms` at matching record counts on the same runner. The isolated soak uses the job directory. The log reports whether the two directories are on different volumes. A single pair of measurements cannot establish the cause of a latency spike.

CI builds the gateway and console broker with the optional `soak-timings` feature for the isolated soak. For a local run, use a test host with the default pipe free. Build with `cargo build --release --locked --features aegis-runtime/soak-timings --bin aegis-agentd --bin aegis-audit-broker` and run `./scripts/soak_windows_stack.ps1 -MeasureLatency`. Rebuild without the feature before using the binaries outside the test. The test keeps the normal workload, deadlines, archive verification and durability barriers.

Use `./scripts/soak_windows_stack.ps1 -Minutes 10 -MeasureLatency` for 4,500 reads or `-Minutes 60` for 27,000. The isolated harness expects a fresh archive with exactly two records per successful read. It records memory, handles and CPU usage separately for the broker and gateway. The concurrency sweep has its own schedule. The installed-service runner keeps its original duration limits.

If the isolated client fails, the runner waits for the console processes to stop and tries `aegis-audit-broker --verify-read-only --data-dir PATH` on its disposable archive. This command requires the existing broker key and lock. It rejects a busy store, a pending write, an unpublished checkpoint, an extra segment or a failed authentication. It never initializes, repairs or cleans up the store. The existing `--verify` command can initialize or recover a store and remains the success-path check.

On failure, `soak_archive_read_only=verified` reports an authenticated record count. The runner compares it with twice the completed request count and separately counts all `dispatch_busy` refusals. Equal counts alone cannot establish which requests committed. An unavailable check, including when using an older broker, reports no count. Neither result changes the original client failure. The installed-service runner never inspects the live journal.

The instrumented client and gateway record numeric connection timing, HTTP status and failure phase, including partial results. A connection with no client response never counts as a successful denial. The report pairs only unique loopback ports. Reused ports contribute to aggregate counts without attributing a particular client latency to a server request. The smoke client keeps its three-second timeout. The soak client's ten-second timeout tests a different workload.

Client start lag measures delay from scheduled release to the start of HTTP work. HTTP latency includes waiting for acceptance. Gateway timing starts at socket acceptance. The dispatch measurement includes the two audit calls. Each pipe exchange includes broker storage time, including both checkpoint writes and the journal write. The summary shows the nested times for the same slowest dispatch, since independently computed percentiles can describe different requests. These elapsed times include any time the runner suspended a process.

The timing build writes numeric samples to redirected test logs. The runner prints aggregate measurements and removes its temporary logs. A missing or inconsistent sample count fails the timed run. Normal builds omit the Rust timing output.

For a short burst on the same isolated host, run `./scripts/smoke_windows_stack.ps1 -MeasureLatency` with the timing build and `aegisctl` in `target/release`. This uses the same smoke client and connection checks as the service comparison. Run `-CheckRecovery` separately.

The optional lookup detail divides `lookup_wait` into elapsed time until the async task acquires its slot (`lookup_slot_wait`), preparation before submission (`lookup_prepare`) and time until the blocking worker starts the lookup (`lookup_worker_start`). Slot time includes waking and rescheduling the waiter. Worker time includes submission and scheduling. Neither measures CPU time alone. The slowest wait line shows all three durations and authentication from one observation. Older logs with only the aggregate wait and authentication still work. A partial set of details or a split that fails to sum to its wait invalidates the report.

To time output itself, each diagnostic lookup also reports its predecessor on the same gateway. The first has no predecessor and the last has no successor, so an uninterrupted run of N lookups has N-1 hold and output samples. `lookup_hold` ends just before unlock. `lookup_output` includes formatting, waiting for stdout and writing the timing rows. `lookup_handoff` measures the gap to acquisition only when the new task had already queued at the previous release marker. This can include scheduling and unlock work. Idle intervals are excluded. The `slowest_slot_us` line walks backward across earlier holds, clipping them to the actual wait. Missing history and intervals with no demonstrated contention stay unattributed. The estimate uses integer microseconds and can accumulate rounding error. It does not identify a particular client.

For both rollback and upgrade on the disposable service host, the test runs the standard and diagnostic gateways once in that order and then in reverse. Each run uses a fresh gateway and the existing three-second smoke client. All four must pass, and the stopped journal must extend its previous history by 540 records before proceeding. These probes can affect timing. Compare the same workload and broker on one host before drawing conclusions.

The optional storage breakdown separates opening and authenticating the active segment, flushing each checkpoint, publishing each replacement (including directory synchronization where applicable), and flushing the journal. These intervals sit inside the four original stages. File creation, serialization, writing, rotation and other work can account for the remainder. The slowest append line uses one observation throughout. Older four-stage logs still work.

After the installed-service trial, CI runs the release storage benchmark with synthetic data in the default temporary directory on the same host. It reports whether the volume matches the service volume and checks all 1,668 appends. This separate process measures the current implementation under a different identity. It cannot attribute a previous timeout to a specific storage operation. A diagnostic success never clears a service failure.

### Coverage

On pull requests to `main` and pushes to `main`, the [Coverage workflow](.github/workflows/coverage.yml) runs the Windows Rust workspace tests and Python 3.13 unit tests under instrumentation. The job summary lists line coverage by file and language. The `windows-coverage` artifact contains the summary, both LCOV files and Python XML for 14 days.

The check requires at least 80% of changed executable lines reported by the two tools to be hit, combined across Rust and Python. It compares the tested revision with the pull request base or the previous tip of `main`. Changes with no measured executable lines show `N/A`. These figures do not include the separate PowerShell smoke and soak runs, Linux tests, or manual service checks.

Run the offline Python regressions from the repository root with `python -E -s -B -m unittest discover -s scripts -p "test_*.py"`.

## Documentation

Project-specific planning and operational records live in the local-only `project-docs/` directory. It is intentionally excluded by this clone's local `.git/info/exclude` and must not be committed.

## Security reporting

Do not use AegisOS to control systems you do not own or administer. Report security issues privately to the project maintainer.


### Audit journal integrity and concurrency

The production audit path is now owned by `aegis-audit-broker`, not by the gateway. Records use HMAC-SHA-256 with domain separation and a monotonic sequence/segment chain. The HMAC key is protected with DPAPI CurrentUser scope under the broker's virtual service identity. The broker's data directory ACL denies modification by the interactive gateway user; the named-pipe ACL allows only that configured user and SYSTEM, and remote pipe clients are rejected.

The broker persists an authenticated pending intent, appends and flushes the record, then publishes the committed checkpoint. Recovery authenticates and flushes a complete pending record again before promotion. It truncates a partial write to the previous committed offset and flushes that change. If publication fails, the in-memory intent stays pending. Unexpected bytes without a pending intent fail closed. The broker authenticates the full active segment before each append (default limit 1,024 records) and verifies the complete archive at startup.

On Windows each append opens the segment once for reading and appending. This handle denies other writers and renames through checkpoint publication and closes before the broker replies. The broker checks the volume serial and 128-bit file ID across appends where supported. Rotation clears the remembered identity. An unexpected change or loss of an established identity stops the append. Every append still rereads and authenticates all committed records in the active segment, including on filesystems without file IDs. No journal migration is required.

This protects against ordinary unprivileged processes running as the interactive gateway user, assuming the service identity and ProgramData ACLs remain intact. Local administrators, SYSTEM, compromise of the broker identity, and rollback of the entire protected host state remain outside the local threat boundary; stronger protection against those threats requires an independently administered remote append-only/WORM checkpoint. The legacy unkeyed `AuditJournal` remains in `aegis-core` for compatibility/tests but is no longer the runtime gateway audit sink.
