use aegis_core::{Capability, now_unix_ms};
use aegis_runtime::DEFAULT_MUTATION_CONFIG;
use aegis_runtime::agent_store::AgentStore;
use aegis_runtime::approval_store::{
    ApprovalBinding, ApprovalScope, ApprovalStore, IssuedApproval, PreviewReceipt,
};
use aegis_runtime::local_control::{self, ActivationReceipt, DEFAULT_CONTROL_PIPE_NAME};
use aegis_runtime::quarantine::{QuarantineState, QuarantineStore};
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use zeroize::{Zeroize, Zeroizing};

fn main() -> ExitCode {
    report_result(run())
}

fn report_result(result: io::Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("AegisOS CLI error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next().as_deref()) {
        (Some("agent"), Some("create")) => create_agent(),
        (Some("agent"), Some("list")) => list_agents(),
        (Some("agent"), Some("revoke")) => {
            let id = args.next().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Usage: aegisctl agent revoke <agent-id>",
                )
            })?;
            revoke_agent(&id)
        }
        (Some("approval"), Some("issue")) => match args.next().as_deref() {
            None => issue_approval_interactive(),
            Some("--preview-file") => {
                let path = args.next().ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Usage: aegisctl approval issue --preview-file <path>",
                    )
                })?;
                if args.next().is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "Usage: aegisctl approval issue --preview-file <path>",
                    ));
                }
                issue_approval_from_file(&path)
            }
            Some(_) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Usage: aegisctl approval issue [--preview-file <path>]",
            )),
        },
        (Some("approval"), Some("activate")) => {
            let id = args.next().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Usage: aegisctl approval activate <approval-id>",
                )
            })?;
            if args.next().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Usage: aegisctl approval activate <approval-id>",
                ));
            }
            activate_approval(&id)
        }
        (Some("approval"), Some("list")) => list_approvals(),
        (Some("approval"), Some("revoke")) => {
            let id = args.next().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Usage: aegisctl approval revoke <approval-id>",
                )
            })?;
            revoke_approval(&id)
        }
        (Some("quarantine"), Some("status")) => {
            let id = args.next().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Usage: aegisctl quarantine status <operation-id>",
                )
            })?;
            if args.next().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Usage: aegisctl quarantine status <operation-id>",
                ));
            }
            quarantine_status(&id)
        }
        (Some("quarantine"), Some("restore")) => {
            let id = args.next().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Usage: aegisctl quarantine restore <operation-id>",
                )
            })?;
            if args.next().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Usage: aegisctl quarantine restore <operation-id>",
                ));
            }
            quarantine_restore(&id)
        }
        (Some("quarantine"), Some("cleanup")) => {
            if args.next().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Usage: aegisctl quarantine cleanup",
                ));
            }
            quarantine_cleanup()
        }
        _ => {
            println!("AegisOS local administration");
            println!("  aegisctl agent create");
            println!("  aegisctl agent list");
            println!("  aegisctl agent revoke <agent-id>");
            if DEFAULT_MUTATION_CONFIG.enabled {
                println!("  aegisctl approval issue [--preview-file <path>]");
                println!("  aegisctl approval activate <approval-id>");
            }
            println!("  aegisctl approval list");
            println!("  aegisctl approval revoke <approval-id>");
            println!("  aegisctl quarantine status <operation-id>");
            println!("  aegisctl quarantine restore <operation-id>");
            println!("  aegisctl quarantine cleanup");
            Ok(())
        }
    }
}

fn create_agent() -> io::Result<()> {
    println!("AegisOS agent enrollment — read-only capabilities only");
    let name = prompt("Agent name: ")?;
    let capability_input = prompt(
        "Capabilities (system_info_read, process_list_read, file_metadata_read, file_preview_read; comma-separated): ",
    )?;

    let mut capabilities = Vec::new();
    for item in capability_input.split(',').map(str::trim) {
        match item {
            "system_info_read" => capabilities.push(Capability::SystemInfoRead),
            "process_list_read" => capabilities.push(Capability::ProcessListRead),
            "file_metadata_read" => capabilities.push(Capability::FileMetadataRead),
            "file_preview_read" => capabilities.push(Capability::FilePreviewRead),
            "" => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Unsupported capability: {item}"),
                ));
            }
        }
    }

    let filesystem_roots = if capabilities.contains(&Capability::FileMetadataRead)
        || capabilities.contains(&Capability::FilePreviewRead)
    {
        let roots_input =
            prompt("Approved filesystem roots (comma-separated absolute directories): ")?;
        roots_input
            .split(',')
            .map(str::trim)
            .filter(|root| !root.is_empty())
            .map(PathBuf::from)
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };

    println!("\nEnrollment summary");
    println!("  Name: {}", name.trim());
    for capability in &capabilities {
        println!("  Grant: {capability:?}");
    }
    if !filesystem_roots.is_empty() {
        println!("  Filesystem roots: {:?}", filesystem_roots);
    }
    println!("  Remote access: disabled");
    println!("  File writes / process termination / admin: not available");
    let confirmation = prompt("Type ENROLL to confirm: ")?;
    if confirmation.trim() != "ENROLL" {
        println!("Enrollment cancelled.");
        return Ok(());
    }

    require_sensitive_output_terminal()?;
    let mut store = AgentStore::load_default()?;
    let enrolled = store.create_agent_with_roots(&name, &capabilities, &filesystem_roots)?;
    println!("\nAgent enrolled.");
    println!("  ID: {}", enrolled.id);
    println!("  Name: {}", enrolled.name);
    println!("  Token (shown once; copy it now):");
    println!("{}", enrolled.token);
    println!("The token itself is not stored. Only its SHA-256 digest is persisted.");
    println!("The local gateway reloads agent records on each request; no restart is required.");
    Ok(())
}

fn list_agents() -> io::Result<()> {
    let store = AgentStore::load_default()?;
    if store.records().is_empty() {
        println!("No agents are enrolled.");
        return Ok(());
    }
    for record in store.records() {
        println!(
            "{} | {} | enabled={} | capabilities={:?} | roots={:?}",
            record.id, record.name, record.enabled, record.capabilities, record.filesystem_roots
        );
    }
    Ok(())
}

fn revoke_agent(id: &str) -> io::Result<()> {
    let mut store = AgentStore::load_default()?;
    if !store.records().iter().any(|record| record.id == id) {
        println!("Agent not found.");
        return Ok(());
    }
    let confirmation = prompt(&format!("Type REVOKE {id} to revoke this agent: "))?;
    if confirmation.trim() != format!("REVOKE {id}") {
        println!("Revocation cancelled.");
        return Ok(());
    }
    if store.revoke_agent(id)? {
        println!("Agent revoked. Its token will no longer authenticate.");
    }
    Ok(())
}

// An eligible preview alone does not imply an agent can use a session. Check
// before prompting, opening caller-supplied files or touching approval state.
fn require_approval_handoff() -> io::Result<()> {
    if !DEFAULT_MUTATION_CONFIG.enabled {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "approval handoff unavailable because the default gateway disables file mutation. Existing approvals can still be listed or revoked.",
        ));
    }
    Ok(())
}

// Input collection produces a proposed binding only. The CLI checks the
// handoff gate before reading a file or prompting, and confirms before issuance.
type Prompt<'a> = dyn FnMut(&str) -> io::Result<String> + 'a;

fn prompt_user_sid(prompt: &mut Prompt<'_>, detected_sid: String) -> io::Result<String> {
    if !detected_sid.is_empty() {
        println!("  Detected current Windows user SID: {detected_sid}");
    }
    let user_sid_input =
        prompt("Current Windows user SID (press Enter to accept detected value): ")?;
    if !detected_sid.is_empty()
        && !user_sid_input.trim().is_empty()
        && user_sid_input.trim() != detected_sid
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "entered SID does not match the current Windows user",
        ));
    }
    Ok(if user_sid_input.trim().is_empty() {
        detected_sid
    } else {
        user_sid_input.trim().to_owned()
    })
}

fn prompt_scope_and_lifetime(prompt: &mut Prompt<'_>) -> io::Result<(ApprovalScope, u128)> {
    let scope = match prompt("Scope (approved_roots or broader_user_files): ")?.trim() {
        "approved_roots" => ApprovalScope::ApprovedRoots,
        "broader_user_files" => ApprovalScope::BroaderUserFiles,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid approval scope",
            ));
        }
    };
    let ttl_minutes = prompt("Approval lifetime in minutes (1-60): ")?
        .trim()
        .parse::<u128>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid approval lifetime"))?;
    if !(1..=60).contains(&ttl_minutes) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "approval lifetime must be 1-60 minutes",
        ));
    }
    Ok((scope, ttl_minutes))
}

fn issue_approval_interactive() -> io::Result<()> {
    require_approval_handoff()?;
    let (binding, ttl_minutes) = read_interactive_approval(&mut prompt)?;
    finalize_approval(binding, ttl_minutes)
}

fn read_interactive_approval(prompt: &mut Prompt<'_>) -> io::Result<(ApprovalBinding, u128)> {
    println!("AegisOS local preview approval — no filesystem operation is executed");
    println!(
        "Provide the values from one completed, eligible preview. Conflicting previews cannot be approved."
    );
    let agent_id = prompt("Agent ID: ")?.trim().to_owned();
    let user_sid = prompt_user_sid(prompt, current_user_sid().unwrap_or_default())?;
    let plan_hash = prompt("Preview plan hash (64 hexadecimal characters): ")?
        .trim()
        .to_owned();
    let action = prompt("Action (create, replace, move, delete): ")?
        .trim()
        .to_owned();
    let source_path = optional_prompt(prompt, "Exact source path (blank when not applicable): ")?;
    let destination_path = optional_prompt(
        prompt,
        "Exact destination path (blank when not applicable): ",
    )?;
    let source_identity = optional_prompt(
        prompt,
        "Source handle identity from preview (blank when not applicable): ",
    )?;
    let destination_identity = optional_prompt(
        prompt,
        "Destination handle identity from preview (blank when not applicable): ",
    )?;
    let conflict = optional_prompt(
        prompt,
        "Preview conflict code (must be blank for approval): ",
    )?;
    let approval_level = prompt("Approval level (user or protected_os): ")?
        .trim()
        .to_owned();
    let protected_os = parse_yes_no(&prompt("Protected OS location? (yes/no): ")?)?;
    let (scope, ttl_minutes) = prompt_scope_and_lifetime(prompt)?;
    let (staged_artifact_id, staged_artifact_hash, staged_artifact_len) =
        prompt_staged_artifact(prompt, &action)?;

    let binding = ApprovalBinding {
        agent_id,
        user_sid,
        plan_hash,
        action,
        source_path,
        destination_path,
        source_identity,
        destination_identity,
        staged_artifact_id,
        staged_artifact_hash,
        staged_artifact_len,
        conflict,
        approval_level,
        scope,
        protected_os,
    };
    Ok((binding, ttl_minutes))
}

fn issue_approval_from_file(path: &str) -> io::Result<()> {
    require_approval_handoff()?;
    let file = fs::File::open(path)?;
    let (binding, ttl_minutes) = read_preview_approval(file, &mut prompt)?;
    finalize_approval(binding, ttl_minutes)
}

fn read_preview_approval(
    reader: impl Read,
    prompt: &mut Prompt<'_>,
) -> io::Result<(ApprovalBinding, u128)> {
    let mut bytes = Vec::new();
    reader.take(64 * 1024).read_to_end(&mut bytes)?;
    let document: serde_json::Value = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    let receipt_value = document
        .get("data")
        .and_then(|data| data.get("approval_receipt"))
        .or_else(|| document.get("approval_receipt"))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "preview receipt not found"))?;
    let receipt: PreviewReceipt =
        serde_json::from_value(receipt_value.clone()).map_err(io::Error::other)?;
    if !receipt.eligible || receipt.conflict.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "only an eligible, conflict-free preview can be approved",
        ));
    }
    let user_sid = prompt_user_sid(prompt, current_user_sid().unwrap_or_default())?;
    let (scope, ttl_minutes) = prompt_scope_and_lifetime(prompt)?;
    let action = receipt.action.clone();
    let (staged_artifact_id, staged_artifact_hash, staged_artifact_len) =
        prompt_staged_artifact(prompt, &action)?;
    let binding = ApprovalBinding {
        agent_id: receipt.agent_id,
        user_sid,
        plan_hash: receipt.plan_hash,
        action: receipt.action,
        source_path: receipt.source_path,
        destination_path: receipt.destination_path,
        source_identity: receipt.source_identity,
        destination_identity: receipt.destination_identity,
        staged_artifact_id,
        staged_artifact_hash,
        staged_artifact_len,
        conflict: receipt.conflict,
        approval_level: receipt.approval_required,
        scope,
        protected_os: receipt.protected_os,
    };
    Ok((binding, ttl_minutes))
}

fn prompt_staged_artifact(
    prompt: &mut Prompt<'_>,
    action: &str,
) -> io::Result<(Option<String>, Option<String>, Option<u64>)> {
    if !matches!(action, "create" | "replace") {
        return Ok((None, None, None));
    }
    let artifact_id = prompt("Staged artifact ID: ")?.trim().to_owned();
    let artifact_hash = prompt("Staged artifact SHA-256 (64 hexadecimal characters): ")?
        .trim()
        .to_owned();
    let artifact_len = prompt("Staged artifact byte length: ")?
        .trim()
        .parse::<u64>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid artifact byte length"))?;
    Ok((Some(artifact_id), Some(artifact_hash), Some(artifact_len)))
}

fn confirm_approval(
    binding: &ApprovalBinding,
    ttl_minutes: u128,
    prompt: &mut Prompt<'_>,
) -> io::Result<bool> {
    println!("\nExact approval summary");
    println!("  Agent: {}", binding.agent_id);
    println!("  User SID: {}", binding.user_sid);
    println!("  Plan hash: {}", binding.plan_hash);
    println!("  Action: {}", binding.action);
    println!("  Source: {}", display_optional(&binding.source_path));
    println!(
        "  Destination: {}",
        display_optional(&binding.destination_path)
    );
    println!(
        "  Source identity: {}",
        display_optional(&binding.source_identity)
    );
    println!(
        "  Destination identity: {}",
        display_optional(&binding.destination_identity)
    );
    println!(
        "  Staged artifact ID: {}",
        display_optional(&binding.staged_artifact_id)
    );
    println!(
        "  Staged artifact hash: {}",
        display_optional(&binding.staged_artifact_hash)
    );
    println!(
        "  Staged artifact length: {}",
        binding
            .staged_artifact_len
            .map(|length| length.to_string())
            .unwrap_or_else(|| "<none>".into())
    );
    println!("  Conflict: {}", display_optional(&binding.conflict));
    println!("  Approval level: {}", binding.approval_level);
    println!("  Scope: {:?}", binding.scope);
    println!("  Protected OS: {}", binding.protected_os);
    println!("  Lifetime: {ttl_minutes} minute(s)");
    let confirmation = prompt(&format!(
        "Type APPROVE {} to issue this one-use approval: ",
        binding.plan_hash
    ))?;
    Ok(confirmation.trim() == format!("APPROVE {}", binding.plan_hash))
}

fn finalize_approval(binding: ApprovalBinding, ttl_minutes: u128) -> io::Result<()> {
    require_sensitive_output_terminal()?;
    if !confirm_approval(&binding, ttl_minutes, &mut prompt)? {
        println!("Approval cancelled.");
        return Ok(());
    }
    let mut store = ApprovalStore::load_default()?;
    let issued = store.issue_persisted(binding.clone(), now_unix_ms(), ttl_minutes * 60_000)?;
    finish_issuance(
        issued,
        |id, secret| local_control::activate(DEFAULT_CONTROL_PIPE_NAME, id, secret, binding),
        |id| store.revoke_persisted(id),
    )
}

fn finish_issuance(
    issued: IssuedApproval,
    activate: impl FnOnce(&str, &str) -> io::Result<ActivationReceipt>,
    revoke: impl FnOnce(&str) -> io::Result<bool>,
) -> io::Result<()> {
    let id = issued.id;
    let result = activate_for_cli(
        Zeroizing::new(issued.secret),
        |secret| activate(&id, secret),
        "Approval issued and activated locally.",
    );
    if let Err(error) = result {
        let reason = match revoke(&id) {
            Ok(true) => return Err(error),
            Ok(false) => "approval not found".to_owned(),
            Err(cleanup) => cleanup.kind().to_string(),
        };
        return Err(io::Error::other(format!(
            "{error}. Revocation unconfirmed for approval {id} ({reason}). Check its status before retrying."
        )));
    }
    println!("  ID: {id}");
    println!("  Expires at (Unix ms): {}", issued.expires_at_unix_ms);
    Ok(())
}

// Only the success/failure status crosses into CLI output. A pipe error may
// contain peer-supplied text, so keep its category without forwarding the body.
fn activate_for_cli(
    secret: Zeroizing<String>,
    activate: impl FnOnce(&str) -> io::Result<ActivationReceipt>,
    confirmation: &'static str,
) -> io::Result<()> {
    let mut receipt = activate(&secret).map_err(|error| {
        let kind = error.kind();
        io::Error::new(kind, format!("approval activation failed ({kind})"))
    })?;
    receipt.session_id.zeroize();
    println!("\n{confirmation}");
    Ok(())
}

fn activate_approval(id: &str) -> io::Result<()> {
    require_approval_handoff()?;
    require_sensitive_output_terminal()?;
    let store = ApprovalStore::load_default()?;
    let record = store
        .list()
        .into_iter()
        .find(|record| record.id == id)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "approval not found"))?;
    if record.consumed {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "approval has already been consumed",
        ));
    }
    println!("\nExact activation binding");
    println!("  Agent: {}", record.binding.agent_id);
    println!("  User SID: {}", record.binding.user_sid);
    println!("  Plan hash: {}", record.binding.plan_hash);
    println!("  Action: {}", record.binding.action);
    println!(
        "  Source: {}",
        display_optional(&record.binding.source_path)
    );
    println!(
        "  Destination: {}",
        display_optional(&record.binding.destination_path)
    );
    println!(
        "  Source identity: {}",
        display_optional(&record.binding.source_identity)
    );
    println!(
        "  Destination identity: {}",
        display_optional(&record.binding.destination_identity)
    );
    println!("  Approval ID: {}", record.id);
    println!("  Expires at (Unix ms): {}", record.expires_at_unix_ms);
    let confirmation = prompt(&format!("Type ACTIVATE {} to continue: ", record.id))?;
    if confirmation.trim() != format!("ACTIVATE {}", record.id) {
        println!("Activation cancelled.");
        return Ok(());
    }
    let secret = Zeroizing::new(rpassword::prompt_password(
        "Approval secret (input hidden): ",
    )?);
    activate_for_cli(
        secret,
        |secret| {
            local_control::activate(
                DEFAULT_CONTROL_PIPE_NAME,
                &record.id,
                secret,
                record.binding,
            )
        },
        "Approval activated locally.",
    )
}

fn list_approvals() -> io::Result<()> {
    let store = ApprovalStore::load_default()?;
    let records = store.list();
    if records.is_empty() {
        println!("No local approvals are stored.");
        return Ok(());
    }
    for record in records {
        println!(
            "{} | agent={} | action={} | scope={:?} | protected_os={} | consumed={} | expires_at_ms={} | source={} | destination={}",
            record.id,
            record.binding.agent_id,
            record.binding.action,
            record.binding.scope,
            record.binding.protected_os,
            record.consumed,
            record.expires_at_unix_ms,
            display_optional(&record.binding.source_path),
            display_optional(&record.binding.destination_path),
        );
    }
    Ok(())
}

fn revoke_approval(id: &str) -> io::Result<()> {
    let mut store = ApprovalStore::load_default()?;
    if !store.list().iter().any(|record| record.id == id) {
        println!("Approval not found.");
        return Ok(());
    }
    let confirmation = prompt(&format!("Type REVOKE {id} to revoke this approval: "))?;
    if confirmation.trim() != format!("REVOKE {id}") {
        println!("Revocation cancelled.");
        return Ok(());
    }
    if store.revoke_persisted(id)? {
        println!("Approval revoked.");
    }
    Ok(())
}

fn quarantine_store() -> io::Result<QuarantineStore> {
    const MAX_QUARANTINE_BYTES: u64 = 1 << 30;
    const QUARANTINE_TTL_MS: u128 = 7 * 24 * 60 * 60 * 1_000;
    QuarantineStore::new(
        QuarantineStore::default_directory()?,
        MAX_QUARANTINE_BYTES,
        QUARANTINE_TTL_MS,
    )
}

fn required_current_sid() -> io::Result<String> {
    current_user_sid().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the current Windows user SID is unavailable",
        )
    })
}

fn quarantine_status(operation_id: &str) -> io::Result<()> {
    let store = quarantine_store()?;
    let sid = required_current_sid()?;
    let record = store
        .get(operation_id, &sid)
        .map_err(|error| io::Error::other(format!("quarantine lookup failed: {error:?}")))?;
    println!("Operation: {}", record.operation_id);
    println!("State: {:?}", record.state);
    println!("Original path: {}", record.original_path.display());
    println!("Approval: {}", record.approval_id);
    println!("Expires at (Unix ms): {}", record.expires_at_unix_ms);
    Ok(())
}

fn quarantine_restore(operation_id: &str) -> io::Result<()> {
    let store = quarantine_store()?;
    let sid = required_current_sid()?;
    let record = store
        .get(operation_id, &sid)
        .map_err(|error| io::Error::other(format!("quarantine lookup failed: {error:?}")))?;
    if record.state != QuarantineState::Quarantined {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "only a quarantined operation can be restored",
        ));
    }
    let confirmation = prompt(&format!(
        "Type RESTORE {operation_id} to restore {}: ",
        record.original_path.display()
    ))?;
    if confirmation.trim() != format!("RESTORE {operation_id}") {
        println!("Restore cancelled.");
        return Ok(());
    }
    let restored = store
        .restore(operation_id, &sid)
        .map_err(|error| io::Error::other(format!("quarantine restore failed: {error:?}")))?;
    println!("Restored {}", restored.original_path.display());
    Ok(())
}

fn quarantine_cleanup() -> io::Result<()> {
    let store = quarantine_store()?;
    let removed = store
        .expire(now_unix_ms())
        .map_err(|error| io::Error::other(format!("quarantine cleanup failed: {error:?}")))?;
    println!("Expired quarantine records removed: {removed}");
    Ok(())
}

fn current_user_sid() -> Option<String> {
    let output = Command::new("whoami.exe")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .split(|character: char| character == '\"' || character == ',' || character.is_whitespace())
        .find(|field| field.starts_with("S-1-"))
        .map(str::to_owned)
}

fn parse_yes_no(value: &str) -> io::Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "yes" | "y" => Ok(true),
        "no" | "n" => Ok(false),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected yes or no",
        )),
    }
}

fn optional_prompt(prompt: &mut Prompt<'_>, label: &str) -> io::Result<Option<String>> {
    let value = prompt(label)?;
    let value = value.trim();
    Ok((!value.is_empty()).then(|| value.to_owned()))
}

fn display_optional(value: &Option<String>) -> &str {
    value.as_deref().unwrap_or("<none>")
}

fn require_sensitive_output_terminal() -> io::Result<()> {
    ensure_sensitive_output_is_interactive(io::stdout().is_terminal())
}

fn ensure_sensitive_output_is_interactive(stdout_is_terminal: bool) -> io::Result<()> {
    if stdout_is_terminal {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "refusing to display one-time sensitive material unless stdout is an interactive terminal",
        ))
    }
}

fn prompt(label: &str) -> io::Result<String> {
    print!("{label}");
    io::stdout().flush()?;
    let mut value = String::new();
    io::stdin().read_line(&mut value)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensitive_output_rejects_redirected_stdout() {
        let error = ensure_sensitive_output_is_interactive(false).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotConnected);
    }

    #[test]
    fn sensitive_output_allows_an_interactive_terminal() {
        ensure_sensitive_output_is_interactive(true).unwrap();
    }

    const SECRET: &str = "synthetic-approval-secret";
    const SESSION: &str = "synthetic-session-id";

    fn issued() -> IssuedApproval {
        IssuedApproval {
            id: "test-approval".into(),
            secret: SECRET.into(),
            expires_at_unix_ms: 42,
        }
    }

    fn activate(secret: &str) -> io::Result<ActivationReceipt> {
        assert!(secret == SECRET);
        Ok(ActivationReceipt {
            session_id: SESSION.into(),
            expires_at_unix_ms: 42,
        })
    }

    fn rejected() -> io::Error {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("untrusted response: {SECRET} {SESSION}"),
        )
    }

    // Capture both real streams, including accidental println!/eprintln! calls
    // outside the success formatter. Never dump captured credentials on failure.
    fn check_output(name: &str, confirmation: &str, exercise: impl FnOnce()) {
        const CHILD: &str = "AEGISCTL_OUTPUT_TEST";
        if std::env::var(CHILD).as_deref() == Ok(name) {
            exercise();
            return;
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &format!("tests::{name}"), "--nocapture"])
            .env(CHILD, name)
            .output()
            .unwrap();
        assert!(output.status.success(), "output test subprocess failed");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        for stream in [&stdout, &stderr] {
            assert!(!stream.contains(SECRET), "approval secret disclosed");
            assert!(!stream.contains(SESSION), "session identifier disclosed");
        }
        // Also detect an empty test selection or silently swallowed failures.
        assert_eq!(stdout.matches(confirmation).count(), 1);
        assert!(stderr.contains("AegisOS CLI error: approval activation failed"));
    }

    #[test]
    fn issuance_keeps_credentials_private() {
        check_output(
            "issuance_keeps_credentials_private",
            "Approval issued and activated locally.",
            || {
                finish_issuance(
                    issued(),
                    |id, secret| {
                        assert_eq!(id, "test-approval");
                        activate(secret)
                    },
                    |_| panic!("successful issuance must not revoke"),
                )
                .unwrap();

                let mut revoked = false;
                let result = finish_issuance(
                    issued(),
                    |_, _| Err(rejected()),
                    |id| {
                        assert_eq!(id, "test-approval");
                        revoked = true;
                        Ok(true)
                    },
                );
                assert!(revoked);
                assert_eq!(
                    result.as_ref().unwrap_err().kind(),
                    io::ErrorKind::PermissionDenied
                );
                assert_eq!(report_result(result), ExitCode::FAILURE);
            },
        );
    }

    #[test]
    fn activation_keeps_credentials_private() {
        let confirmation = "Approval activated locally.";
        check_output("activation_keeps_credentials_private", confirmation, || {
            activate_for_cli(Zeroizing::new(SECRET.into()), activate, confirmation).unwrap();
            let result = activate_for_cli(
                Zeroizing::new(SECRET.into()),
                |_| Err(rejected()),
                confirmation,
            );
            assert_eq!(report_result(result), ExitCode::FAILURE);
        });
    }

    #[test]
    fn failed_issuance_reports_unconfirmed_revocation_without_raw_errors() {
        for cleanup in [Ok(false), Err(rejected())] {
            let error = finish_issuance(issued(), |_, _| Err(rejected()), |_| cleanup).unwrap_err();
            let message = error.to_string();
            assert!(message.contains("Revocation unconfirmed for approval test-approval"));
            assert!(!message.contains(SECRET));
            assert!(!message.contains(SESSION));
        }
    }
}

#[cfg(test)]
#[path = "../../tests/support/approval_inputs.rs"]
mod approval_inputs;
