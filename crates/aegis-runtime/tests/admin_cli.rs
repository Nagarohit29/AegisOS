//! Exercise the installed command syntax using per-test data directories.
mod support;

use aegis_core::Capability;
use aegis_runtime::agent_store::AgentStore;
use std::fs;
use std::process::Output;
use support::Profile;

const AGENTD: &str = env!("CARGO_BIN_EXE_aegis-agentd");

fn success(output: Output) -> String {
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    String::from_utf8(output.stdout).unwrap()
}

fn failure(output: Output, code: i32, reason: &str) {
    assert_eq!(output.status.code(), Some(code));
    assert!(String::from_utf8_lossy(&output.stderr).contains(reason));
}

#[test]
fn usage_omits_disabled_actions_and_rejects_incomplete_commands() {
    let profile = Profile::new();
    let help = success(profile.cli(&[], None));
    assert!(help.contains("agent create") && help.contains("approval revoke"));
    assert!(!help.contains("approval issue") && !help.contains("approval activate"));
    for args in [
        &["agent", "revoke"][..],
        &["approval", "revoke"],
        &["approval", "issue", "--preview-file"],
        &["approval", "issue", "--preview-file", "missing", "extra"],
        &["approval", "issue", "--unknown"],
        &["approval", "activate"],
        &["approval", "activate", "unknown", "extra"],
        &["quarantine", "status"],
        &["quarantine", "status", "unknown", "extra"],
        &["quarantine", "restore"],
        &["quarantine", "restore", "unknown", "extra"],
        &["quarantine", "cleanup", "extra"],
    ] {
        let output = profile.cli(args, None);
        assert!(output.stdout.is_empty());
        failure(
            output,
            1,
            &format!("Usage: aegisctl {} {}", args[0], args[1]),
        );
    }
    assert!(fs::read_dir(&profile.0).unwrap().next().is_none());
}

#[test]
fn enrollment_cancellation_and_redirected_output_never_create_credentials() {
    let profile = Profile::new();
    let args = ["agent", "create"];
    failure(
        profile.cli(&args, Some("demo\nunsupported\n")),
        1,
        "Unsupported capability",
    );
    let cancelled = success(profile.cli(&args, Some(
        "demo\nsystem_info_read,process_list_read, file_preview_read,file_metadata_read,\nexample, ,another\ncancel\n",
    )));
    for field in [
        "SystemInfoRead",
        "ProcessListRead",
        "FilePreviewRead",
        "FileMetadataRead",
        "Filesystem roots:",
        "Enrollment cancelled.",
    ] {
        assert!(cancelled.contains(field), "{field}");
    }
    let output = profile.cli(&args, Some("demo\nsystem_info_read\nENROLL\n"));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("Token"));
    failure(output, 1, "interactive terminal");
    assert!(fs::read_dir(&profile.0).unwrap().next().is_none());
}

#[test]
fn listing_and_revocation_preserve_secrets_and_require_an_exact_confirmation() {
    let profile = Profile::new();
    let list = ["agent", "list"];
    assert!(success(profile.cli(&list, None)).contains("No agents"));
    let directory = profile.0.join("AegisOS").join("agents");
    let mut store = AgentStore::load(&directory).unwrap();
    let agent = store
        .create_agent("local-test", &[Capability::SystemInfoRead])
        .unwrap();
    let output = success(profile.cli(&list, None));
    assert!(output.contains(&agent.id) && output.contains("enabled=true"));
    assert!(!output.contains(&agent.token), "token disclosed by list");
    let revoke = ["agent", "revoke", &agent.id];
    assert!(success(profile.cli(&revoke, Some("REVOKE wrong\n"))).contains("cancelled"));
    assert!(
        AgentStore::load(&directory)
            .unwrap()
            .authenticate(&agent.token)
            .is_some()
    );
    let confirm = format!("REVOKE {}\n", agent.id);
    assert!(success(profile.cli(&revoke, Some(&confirm))).contains("Agent revoked"));
    assert!(
        AgentStore::load(&directory)
            .unwrap()
            .authenticate(&agent.token)
            .is_none()
    );
    assert!(success(profile.cli(&list, None)).contains("No agents"));
}

#[test]
fn empty_profiles_report_missing_records() {
    let profile = Profile::new();
    for (args, reason) in [
        (&["agent", "revoke", "missing"][..], "Agent not found"),
        (&["approval", "list"], "No local approvals"),
        (&["approval", "revoke", "missing"], "Approval not found"),
        (&["quarantine", "cleanup"], "records removed: 0"),
    ] {
        assert!(success(profile.cli(args, None)).contains(reason));
    }
    for action in ["status", "restore"] {
        let reason = if cfg!(windows) {
            "quarantine lookup failed"
        } else {
            "user SID is unavailable"
        };
        failure(
            profile.cli(&["quarantine", action, "missing"], None),
            1,
            reason,
        );
    }
}

#[cfg(windows)]
#[test]
fn quarantine_restore_checks_the_operation_and_preserves_conflicting_data() {
    use aegis_runtime::quarantine::QuarantineStore;
    let profile = Profile::new();
    let sid = aegis_runtime::local_control::current_process_sid().unwrap();
    let source = profile.0.join("file.txt");
    fs::write(&source, b"original").unwrap();
    let store =
        QuarantineStore::new(profile.0.join("AegisOS").join("quarantine"), 4096, 60_000).unwrap();
    let id = "operation-cli";
    store.prepare(&source, id, "approval-1", &sid).unwrap();
    store.quarantine(id, &sid).unwrap();

    let status = success(profile.cli(&["quarantine", "status", id], None));
    assert!(status.contains("State: Quarantined") && status.contains("Approval: approval-1"));
    let restore = ["quarantine", "restore", id];
    assert!(success(profile.cli(&restore, Some("RESTORE wrong\n"))).contains("cancelled"));
    assert!(!source.exists());
    let confirm = format!("RESTORE {id}\n");
    fs::write(&source, b"new").unwrap();
    failure(
        profile.cli(&restore, Some(&confirm)),
        1,
        "DestinationConflict",
    );
    assert_eq!(fs::read(&source).unwrap(), b"new");
    fs::remove_file(&source).unwrap();
    assert!(success(profile.cli(&restore, Some(&confirm))).contains("Restored"));
    assert_eq!(fs::read(&source).unwrap(), b"original");
    failure(
        profile.cli(&restore, Some(&confirm)),
        1,
        "only a quarantined operation",
    );
}

#[test]
fn daemon_validates_arguments_before_opening_a_store_or_listening() {
    let profile = Profile::new();
    for port in ["1", "65535"] {
        let help = success(profile.run(AGENTD, &["--port", port, "--help"], None));
        assert!(help.contains("127.0.0.1 only"));
    }
    for port in ["0", "65536", "-1", "abc"] {
        failure(
            profile.run(AGENTD, &["--port", port], None),
            2,
            "Port must be an integer",
        );
    }
    failure(profile.run(AGENTD, &["--port"], None), 2, "Missing value");
    failure(
        profile.run(AGENTD, &["--unknown"], None),
        2,
        "Unknown argument",
    );
    assert!(fs::read_dir(&profile.0).unwrap().next().is_none());

    // A regular file at the profile root must stop startup before broker access.
    let blocked = profile.0.join("AegisOS");
    fs::write(&blocked, b"keep").unwrap();
    let output = profile.run(AGENTD, &[], None);
    assert!(output.stdout.is_empty());
    failure(output, 1, "gateway could not start");
    assert_eq!(fs::read(blocked).unwrap(), b"keep");
}
