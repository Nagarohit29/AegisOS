use super::tests::{request, temp_dir};
use super::*;
use aegis_protocol::{
    MAX_REQUEST_ID_BYTES, MAX_SESSION_ID_BYTES, MAX_STAGED_ARTIFACT_ID_BYTES,
    MAX_TARGET_PATH_BYTES, ResponseStatus,
};
use std::fs;
use std::io;
use std::sync::Mutex;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let root = temp_dir("dispatch");
        fs::create_dir(&root).unwrap();
        Self(root)
    }

    fn policy(&self, capabilities: &[Capability]) -> AgentPolicy {
        AgentPolicy {
            enabled: true,
            capabilities: capabilities.iter().copied().collect(),
            filesystem_roots: vec![self.0.clone()],
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct Audit {
    events: Mutex<Vec<AuditEvent>>,
    fail_at: Option<AuditPhase>,
}

impl AuditSink for Audit {
    fn append(&self, event: &AuditEvent) -> io::Result<()> {
        if self.fail_at == Some(event.phase) {
            return Err(io::Error::other("test journal unavailable"));
        }
        self.events.lock().unwrap().push(event.clone());
        Ok(())
    }
}

struct MinimalPlatform;

impl ReadOnlyPlatform for MinimalPlatform {
    fn system_info(&self) -> Result<Value, PlatformError> {
        Ok(serde_json::json!({"os_family": "test"}))
    }

    fn process_list(&self) -> Result<Value, PlatformError> {
        panic!("a denied request must never reach the platform")
    }
}

fn assert_error(response: AgentResponse, code: &str) {
    assert_eq!(response.status, ResponseStatus::Error);
    assert!(response.data.is_none());
    assert_eq!(response.error.unwrap().code, code);
}

#[test]
fn validation_denials_are_audited_with_bounded_utf8_ids() {
    let plane = ControlPlane::new(PolicyEngine::new(), Audit::default(), MinimalPlatform);
    let base = request(AgentOperation::ProcessList);
    let prefix = "x".repeat(MAX_REQUEST_ID_BYTES - 1);
    let invalid = [
        (
            AgentRequest {
                api_version: 0,
                ..base.clone()
            },
            "unsupported_api_version",
            "request-1",
        ),
        (
            AgentRequest {
                contract_version: 0,
                ..base.clone()
            },
            "unsupported_capability_contract_version",
            "request-1",
        ),
        (
            AgentRequest {
                request_id: String::new(),
                ..base.clone()
            },
            "request_id_required",
            "<missing>",
        ),
        (
            AgentRequest {
                request_id: format!("{prefix}é"),
                ..base
            },
            "request_id_too_long",
            prefix.as_str(),
        ),
    ];
    for (item, code, expected_id) in invalid {
        let response = plane.dispatch("agent".into(), item);
        assert_eq!(response.request_id, expected_id);
        assert_error(response, code);
        let mut events = plane.audit.events.lock().unwrap();
        assert_eq!(events.len(), 1);
        let event = events.pop().unwrap();
        assert_eq!(event.phase, AuditPhase::Authorization);
        assert_eq!(event.decision, PolicyDecision::Deny(code.into()));
        assert_eq!(event.request_id, expected_id);
    }
}

#[test]
fn malformed_file_operations_report_the_protocol_error_before_policy() {
    use FilesystemPreviewAction::{Create, Delete};
    let plane = ControlPlane::new(PolicyEngine::new(), Audit::default(), MinimalPlatform);
    for (path, code) in [
        (String::new(), "target_required"),
        ("a".repeat(MAX_TARGET_PATH_BYTES + 1), "target_too_long"),
        ("relative".into(), "target_must_be_absolute"),
    ] {
        let item = request(AgentOperation::FileMetadata { path });
        assert_error(plane.dispatch("agent".into(), item), code);
    }

    let path = Some(std::env::temp_dir().join("file").display().to_string());
    for (action, source, destination, code) in [
        (Delete, None, None, "preview_source_required"),
        (
            Create,
            path.clone(),
            path.clone(),
            "preview_source_unexpected",
        ),
        (Create, None, None, "preview_destination_required"),
        (
            Delete,
            path.clone(),
            path.clone(),
            "preview_destination_unexpected",
        ),
    ] {
        let item = request(AgentOperation::FilesystemPreview {
            action,
            source,
            destination,
        });
        assert_error(plane.dispatch("agent".into(), item), code);
    }

    let session = Some("test-session".to_owned());
    for (action, session_id, staged_artifact_id, code) in [
        (
            FilesystemMutationAction::Create,
            None,
            None,
            "mutation_session_required",
        ),
        (
            FilesystemMutationAction::Create,
            Some("s".repeat(MAX_SESSION_ID_BYTES + 1)),
            None,
            "mutation_session_too_long",
        ),
        (
            FilesystemMutationAction::Create,
            session.clone(),
            None,
            "mutation_artifact_required",
        ),
        (
            FilesystemMutationAction::Create,
            session.clone(),
            Some("a".repeat(MAX_STAGED_ARTIFACT_ID_BYTES + 1)),
            "mutation_artifact_too_long",
        ),
        (
            FilesystemMutationAction::Delete,
            session,
            Some("extra".into()),
            "mutation_artifact_unexpected",
        ),
    ] {
        let item = request(AgentOperation::FilesystemMutation {
            action,
            source: action
                .preview_action()
                .requires_source()
                .then(|| path.clone().unwrap()),
            destination: action
                .preview_action()
                .requires_destination()
                .then(|| path.clone().unwrap()),
            session_id,
            staged_artifact_id,
        });
        assert_error(plane.dispatch("agent".into(), item), code);
    }
    let events = plane.audit.events.lock().unwrap();
    assert_eq!(events.len(), 12);
    assert!(
        events
            .iter()
            .all(|e| e.phase == AuditPhase::Authorization && !e.decision.is_allowed())
    );
}

#[test]
fn replacement_requires_a_complete_existing_destination_identity() {
    let valid = serde_json::json!({
        "exists": true, "volume_serial": u32::MAX, "file_index": 42,
        "size_bytes": 5, "is_directory": false, "readonly": false
    });
    let reject = |value: Option<&str>| {
        assert_eq!(
            approved_replacement_destination(value).unwrap_err().code,
            "approval_binding_mismatch"
        );
    };
    reject(None);
    reject(Some("invalid"));
    for (field, invalid) in [
        ("exists", Value::Bool(false)),
        ("volume_serial", Value::from(u64::from(u32::MAX) + 1)),
        ("file_index", Value::Null),
        ("size_bytes", Value::Null),
        ("is_directory", Value::Null),
        ("readonly", Value::Null),
    ] {
        let mut identity = valid.clone();
        identity[field] = invalid;
        reject(Some(&identity.to_string()));
    }
    let approved = approved_replacement_destination(Some(&valid.to_string())).unwrap();
    assert_eq!(approved.volume_serial, u32::MAX);
    assert_eq!(approved.file_index, 42);
    assert_eq!(approved.byte_length, 5);
}

#[test]
fn unbound_replacement_stops_before_intent_or_session_consumption() {
    let dir = Fixture::new();
    let source = dir.0.join("input.txt");
    let destination = dir.0.join("output.txt");
    fs::write(&source, b"input").unwrap();
    fs::write(&destination, b"output").unwrap();
    let sid = crate::local_control::current_process_sid()
        .unwrap_or_else(|_| "S-1-5-21-1-2-3-4".to_owned());
    let binding = crate::approval_store::ApprovalBinding {
        agent_id: "agent".into(),
        user_sid: sid.clone(),
        plan_hash: "a".repeat(64),
        action: "replace".into(),
        source_path: Some(source.display().to_string()),
        destination_path: Some(destination.display().to_string()),
        source_identity: None,
        destination_identity: None,
        staged_artifact_id: Some("test-artifact".into()),
        staged_artifact_hash: Some("b".repeat(64)),
        staged_artifact_len: Some(5),
        conflict: None,
        approval_level: "user".into(),
        scope: crate::approval_store::ApprovalScope::ApprovedRoots,
        protected_os: false,
    };
    let approvals = dir.0.join("approvals");
    let now = now_unix_ms();
    let issued = crate::approval_store::ApprovalStore::load(&approvals)
        .unwrap()
        .issue_persisted(binding.clone(), now, 60_000)
        .unwrap();
    let sessions = Arc::new(MutationSessionStore::new(&approvals, &sid).unwrap());
    let session = sessions
        .activate(&issued.id, &issued.secret, &binding, now + 1)
        .unwrap();
    let mut plane = ControlPlane::with_mutation_execution(
        PolicyEngine::new(),
        Audit::default(),
        MinimalPlatform,
        sessions.clone(),
        Arc::new(MutationRuntime::new(dir.0.join("runtime")).unwrap()),
    );
    plane
        .register_agent("agent".into(), dir.policy(&[Capability::FileMutation]))
        .unwrap();
    let item = request(AgentOperation::FilesystemMutation {
        action: FilesystemMutationAction::Replace,
        source: binding.source_path,
        destination: binding.destination_path,
        session_id: Some(session.id.as_str().into()),
        staged_artifact_id: binding.staged_artifact_id,
    });
    assert_error(
        plane.dispatch("agent".into(), item),
        "approval_binding_mismatch",
    );
    assert!(sessions.binding_for(&session.id, now_unix_ms()).is_ok());
    let events = plane.audit.events.lock().unwrap();
    assert!(
        !events
            .iter()
            .any(|event| event.outcome.as_deref() == Some("mutation_intent"))
    );
    assert_eq!(fs::read(source).unwrap(), b"input");
    assert_eq!(fs::read(destination).unwrap(), b"output");
}

#[test]
fn registering_sessions_does_not_enable_mutations_and_revocation_is_immediate() {
    let dir = Fixture::new();
    let sessions = MutationSessionStore::new(dir.0.join("approvals"), "S-1-5-21-100").unwrap();
    let mut plane = ControlPlane::with_mutation_sessions(
        PolicyEngine::new(),
        Audit::default(),
        MinimalPlatform,
        Arc::new(sessions),
    );
    assert_eq!(plane.mutation_config, MutationConfig::disabled());
    plane
        .register_agent("agent".into(), dir.policy(&[Capability::FileMutation]))
        .unwrap();
    assert!(
        plane
            .register_agent("agent".into(), dir.policy(&[Capability::ProcessListRead]))
            .is_err()
    );
    let path = dir.0.join("example.txt");
    fs::write(&path, b"unchanged").unwrap();
    let replacement = dir.0.join("replacement.txt");
    fs::write(&replacement, b"replacement").unwrap();
    let replace = request(AgentOperation::FilesystemMutation {
        action: FilesystemMutationAction::Replace,
        source: Some(replacement.display().to_string()),
        destination: Some(path.display().to_string()),
        session_id: Some("test-session".into()),
        staged_artifact_id: Some("test-artifact".into()),
    });
    assert_error(plane.dispatch("agent".into(), replace), "mutation_disabled");
    assert_eq!(fs::read(&path).unwrap(), b"unchanged");
    assert_eq!(fs::read(replacement).unwrap(), b"replacement");
    let item = request(AgentOperation::FilesystemMutation {
        action: FilesystemMutationAction::Delete,
        source: Some(path.display().to_string()),
        destination: None,
        session_id: Some("test-session".into()),
        staged_artifact_id: None,
    });
    assert_error(
        plane.dispatch("agent".into(), item.clone()),
        "mutation_disabled",
    );
    plane.audit.fail_at = Some(AuditPhase::Execution);
    assert_error(
        plane.dispatch("agent".into(), item.clone()),
        "audit_completion_unavailable",
    );
    assert!(plane.revoke_agent("agent"));
    assert!(!plane.revoke_agent("agent"));
    let denied = plane.dispatch("agent".into(), item);
    assert_eq!(denied.status, ResponseStatus::Denied);
    assert_eq!(denied.error.unwrap().code, "agent_not_registered");
    assert_eq!(fs::read(path).unwrap(), b"unchanged");
}

#[test]
fn failed_audit_suppresses_validation_details_and_successful_results() {
    let dir = Fixture::new();
    let mut plane = ControlPlane::new(PolicyEngine::new(), Audit::default(), MinimalPlatform);
    plane
        .register_agent("agent".into(), dir.policy(&[Capability::SystemInfoRead]))
        .unwrap();
    plane.audit.fail_at = Some(AuditPhase::Authorization);
    let mut invalid = request(AgentOperation::ProcessList);
    invalid.request_id.clear();
    assert_error(plane.dispatch("agent".into(), invalid), "audit_unavailable");
    plane.audit.fail_at = Some(AuditPhase::Execution);
    assert_error(
        plane.dispatch("agent".into(), request(AgentOperation::SystemInfo)),
        "audit_completion_unavailable",
    );
}

#[test]
fn minimal_platform_refuses_unsupported_filesystem_operations() {
    let root = std::env::temp_dir();
    let plan = MutationPlan {
        action: FilesystemMutationAction::Delete,
        approved_root: root.clone(),
        source_path: Some(root.join("example.txt")),
        destination_path: None,
        expected_source: None,
        expected_destination: None,
        staged_artifact_path: None,
        quarantine_path: Some(root.join("quarantine")),
    };
    let source = plan.source_path.as_deref().unwrap();
    let roots = std::slice::from_ref(&root);
    assert_eq!(
        MinimalPlatform
            .file_metadata(source, roots)
            .unwrap_err()
            .code,
        "file_metadata_unavailable"
    );
    assert_eq!(
        MinimalPlatform
            .filesystem_preview(FilesystemPreviewAction::Delete, Some(source), None, roots)
            .unwrap_err()
            .code,
        "filesystem_preview_unavailable"
    );
    assert_eq!(
        MinimalPlatform.filesystem_mutation(&plan).unwrap_err().code,
        "mutation_platform_unavailable"
    );
}

#[test]
fn mutation_permit_stays_exclusive_across_threads_until_release() {
    let dir = Fixture::new();
    let runtime = MutationRuntime::new(&dir.0).unwrap();
    let owner = runtime.try_acquire().unwrap();
    // Hold the permit until all contenders have finished. No sleeps or
    // timing assumptions are needed to establish which thread owns it.
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                assert!(runtime.try_acquire().is_none());
            });
        }
    });
    drop(owner);
    assert!(runtime.try_acquire().is_some());
}

#[test]
fn mutation_failures_return_consistent_session_and_recovery_codes() {
    for (error, expected) in [
        (StageError::SessionMismatch, "approval_session_invalid"),
        (StageError::ArtifactChanged, "mutation_conflict"),
        (StageError::QuotaExceeded, "mutation_staging_limit"),
        (StageError::Storage, "mutation_staging_unavailable"),
    ] {
        assert_eq!(stage_platform_error(error).code, expected);
    }
    for (error, expected) in [
        (QuarantineError::Expired, "approval_session_invalid"),
        (QuarantineError::DestinationConflict, "mutation_conflict"),
        (QuarantineError::Storage, "mutation_quarantine_unavailable"),
    ] {
        assert_eq!(quarantine_platform_error(error).code, expected);
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use FilesystemPreviewAction::{Create, Delete, Move, Replace};

    fn access_descriptor(path: &Path) -> Vec<u8> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, GetFileSecurityW};

        let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut needed = 0;
        // SAFETY: The test owns the terminated path and the size output. The
        // first call requests only the size of the self-relative descriptor.
        unsafe {
            GetFileSecurityW(
                path.as_ptr(),
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                0,
                &mut needed,
            );
        }
        assert!(needed > 0 && needed <= 128 * 1024);
        let mut descriptor = vec![0u8; needed as usize];
        // SAFETY: The buffer remains writable for the requested byte count.
        let ok = unsafe {
            GetFileSecurityW(
                path.as_ptr(),
                DACL_SECURITY_INFORMATION,
                descriptor.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        assert_ne!(ok, 0, "{}", io::Error::last_os_error());
        descriptor.truncate(needed as usize);
        descriptor
    }

    #[test]
    fn mutation_replacement_preserves_staged_file_and_retires_metadata() {
        let dir = Fixture::new();
        let source = dir.0.join("input.txt");
        let destination = dir.0.join("original.txt");
        fs::write(&source, b"approved").unwrap();
        fs::write(&destination, b"existing").unwrap();
        let sid = crate::local_control::current_process_sid().unwrap();
        let store = StageStore::new(dir.0.join("metadata"), 1024, 4096).unwrap();
        let staged = store
            .stage_from_path(&source, &destination, &sid, "session")
            .unwrap();
        let id = &staged.artifact_id;
        let payload = store.payload_path_for_runtime(id, &sid, "session").unwrap();
        let original_acl = access_descriptor(&destination);
        let staged_acl = access_descriptor(&payload);
        let adapter = aegis_windows::WindowsMutationAdapter::new();
        let staged_identity = adapter.inspect_path(&payload).unwrap().unwrap();
        adapter
            .apply(&MutationPlan {
                action: FilesystemMutationAction::Replace,
                approved_root: dir.0.clone(),
                expected_source: adapter.inspect_path(&source).unwrap(),
                expected_destination: adapter.inspect_path(&destination).unwrap(),
                source_path: Some(source),
                destination_path: Some(destination.clone()),
                staged_artifact_path: Some(payload.clone()),
                quarantine_path: None,
            })
            .unwrap();
        store.complete_for_runtime(id, &sid, "session").unwrap();
        assert_eq!(store.get(id, &sid, "session"), Err(StageError::NotFound));
        assert!(!payload.exists());
        assert_eq!(fs::read(&destination).unwrap(), b"approved");
        assert_eq!(
            adapter.inspect_path(&destination).unwrap(),
            Some(staged_identity)
        );
        let final_acl = access_descriptor(&destination);
        eprintln!(
            "replacement_acl same_at_start={} matches_original={} matches_staged={}",
            original_acl == staged_acl,
            final_acl == original_acl,
            final_acl == staged_acl
        );
        assert!(
            final_acl == staged_acl,
            "the staged file access rules changed"
        );
    }

    #[test]
    fn native_read_results_follow_the_registered_scope() {
        let dir = Fixture::new();
        let file = dir.0.join("record.txt");
        fs::write(&file, b"example").unwrap();
        let mut plane =
            ControlPlane::new(PolicyEngine::new(), Audit::default(), NativeWindowsPlatform);
        plane
            .register_agent(
                "reader".into(),
                dir.policy(&[
                    Capability::SystemInfoRead,
                    Capability::ProcessListRead,
                    Capability::FileMetadataRead,
                ]),
            )
            .unwrap();
        let read = |op| plane.dispatch("reader".into(), request(op)).data.unwrap();
        let info = read(AgentOperation::SystemInfo);
        assert!(info["logical_processor_count"].as_u64().unwrap() > 0);
        let list = read(AgentOperation::ProcessList);
        assert!(
            list["processes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["process_id"] == std::process::id())
        );
        let metadata = read(AgentOperation::FileMetadata {
            path: file.display().to_string(),
        });
        assert_eq!(metadata["size_bytes"], 7);
        assert_eq!(metadata["is_directory"], false);
        let other = Fixture::new();
        assert_eq!(
            plane.platform.file_metadata(&file, &[]).unwrap_err().code,
            "no_filesystem_roots_granted"
        );
        assert_eq!(
            plane
                .platform
                .file_metadata(&file, std::slice::from_ref(&other.0))
                .unwrap_err()
                .code,
            "target_outside_approved_root"
        );
        assert_eq!(
            plane
                .platform
                .file_metadata(&dir.0.join("absent"), std::slice::from_ref(&dir.0))
                .unwrap_err()
                .code,
            "file_metadata_unavailable"
        );
    }

    #[test]
    fn preview_receipts_and_audit_outcomes_match_without_changing_files() {
        let dir = Fixture::new();
        let source = dir.0.join("source.txt");
        let existing = dir.0.join("existing.txt");
        let new = dir.0.join("new.txt");
        fs::write(&source, b"source").unwrap();
        fs::write(&existing, b"original").unwrap();
        let mut plane =
            ControlPlane::new(PolicyEngine::new(), Audit::default(), NativeWindowsPlatform);
        plane
            .register_agent("preview".into(), dir.policy(&[Capability::FilePreviewRead]))
            .unwrap();
        for (action, label, from, to, eligible) in [
            (Create, "create", None, Some(&existing), false),
            (Replace, "replace", Some(&source), Some(&existing), true),
            (Move, "move", Some(&source), Some(&new), true),
            (Delete, "delete", Some(&source), None, true),
        ] {
            let op = AgentOperation::FilesystemPreview {
                action,
                source: from.map(|p| p.display().to_string()),
                destination: to.map(|p| p.display().to_string()),
            };
            let response = plane.dispatch("preview".into(), request(op));
            assert_eq!(response.status, ResponseStatus::Ok, "{:?}", response.error);
            let data = response.data.unwrap();
            let receipt: PreviewReceipt =
                serde_json::from_value(data["approval_receipt"].clone()).unwrap();
            assert_eq!(receipt.agent_id, "preview");
            assert_eq!(receipt.action, label);
            assert_eq!(receipt.eligible, eligible);
            assert_eq!(receipt.plan_hash.len(), 64);
            assert_eq!(data["plan_hash"], receipt.plan_hash);
            let outcome = if eligible {
                "preview_eligible"
            } else {
                "preview_conflict_destination_exists"
            };
            let events = plane.audit.events.lock().unwrap();
            assert_eq!(events.last().unwrap().outcome.as_deref(), Some(outcome));
        }
        assert_eq!(fs::read(source).unwrap(), b"source");
        assert_eq!(fs::read(existing).unwrap(), b"original");
        assert!(!new.exists());
    }

    #[test]
    fn native_move_preserves_a_conflicting_destination_and_rechecks_identity() {
        let dir = Fixture::new();
        let source = dir.0.join("source.txt");
        let destination = dir.0.join("destination.txt");
        fs::write(&source, b"source data").unwrap();
        let roots = std::slice::from_ref(&dir.0);
        let platform = NativeWindowsPlatform;
        let preview = platform
            .filesystem_preview(Move, Some(&source), Some(&destination), roots)
            .unwrap();
        let identity = preview_path_identity(preview.get("source")).unwrap();
        let plan = MutationPlan {
            action: FilesystemMutationAction::Move,
            approved_root: dir.0.clone(),
            source_path: Some(source.clone()),
            destination_path: Some(destination.clone()),
            expected_source: decode_bound_identity(Some(&identity)).unwrap(),
            expected_destination: None,
            staged_artifact_path: None,
            quarantine_path: None,
        };
        assert!(plan.expected_source.is_some());
        fs::write(&destination, b"existing").unwrap();
        assert_eq!(
            platform.filesystem_mutation(&plan).unwrap_err().code,
            "mutation_conflict"
        );
        assert_eq!(fs::read(&destination).unwrap(), b"existing");
        assert_eq!(fs::read(&source).unwrap(), b"source data");
        fs::remove_file(&destination).unwrap();
        let mut stale = plan.clone();
        stale.expected_source.as_mut().unwrap().file_index ^= 1;
        assert_eq!(
            platform.filesystem_mutation(&stale).unwrap_err().code,
            "mutation_conflict"
        );
        assert!(!destination.exists());
        let result = platform.filesystem_mutation(&plan).unwrap();
        assert_eq!(result["committed"], true);
        assert!(!source.exists());
        assert_eq!(fs::read(destination).unwrap(), b"source data");
    }
}
