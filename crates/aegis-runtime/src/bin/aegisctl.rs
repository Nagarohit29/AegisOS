use aegis_core::Capability;
use aegis_runtime::agent_store::AgentStore;
use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    match run() {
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
        _ => {
            println!("AegisOS local administration");
            println!("  aegisctl agent create");
            println!("  aegisctl agent list");
            println!("  aegisctl agent revoke <agent-id>");
            Ok(())
        }
    }
}

fn create_agent() -> io::Result<()> {
    println!("AegisOS agent enrollment — read-only capabilities only");
    let name = prompt("Agent name: ")?;
    let capability_input =
        prompt("Capabilities (system_info_read, process_list_read; comma-separated): ")?;

    let mut capabilities = Vec::new();
    for item in capability_input.split(',').map(str::trim) {
        match item {
            "system_info_read" => capabilities.push(Capability::SystemInfoRead),
            "process_list_read" => capabilities.push(Capability::ProcessListRead),
            "" => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("Unsupported capability: {item}"),
                ));
            }
        }
    }

    println!("\nEnrollment summary");
    println!("  Name: {}", name.trim());
    for capability in &capabilities {
        println!("  Grant: {capability:?}");
    }
    println!("  Remote access: disabled");
    println!("  File writes / process termination / admin: not available");
    let confirmation = prompt("Type ENROLL to confirm: ")?;
    if confirmation.trim() != "ENROLL" {
        println!("Enrollment cancelled.");
        return Ok(());
    }

    let mut store = AgentStore::load_default()?;
    let enrolled = store.create_agent(&name, &capabilities)?;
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
            "{} | {} | enabled={} | capabilities={:?}",
            record.id, record.name, record.enabled, record.capabilities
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

fn prompt(label: &str) -> io::Result<String> {
    print!("{label}");
    io::stdout().flush()?;
    let mut value = String::new();
    io::stdin().read_line(&mut value)?;
    Ok(value)
}
