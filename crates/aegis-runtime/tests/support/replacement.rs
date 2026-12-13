use super::*;
use FilesystemPreviewAction::Replace;

fn access_descriptor(path: &Path) -> Vec<u8> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, GetFileSecurityW,
        LABEL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    };
    let fields = DACL_SECURITY_INFORMATION
        | OWNER_SECURITY_INFORMATION
        | GROUP_SECURITY_INFORMATION
        | LABEL_SECURITY_INFORMATION;

    let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut needed = 0;
    // SAFETY: The test owns the terminated path and the size output. The
    // first call requests only the size of the self-relative descriptor.
    unsafe {
        GetFileSecurityW(path.as_ptr(), fields, std::ptr::null_mut(), 0, &mut needed);
    }
    assert!(needed > 0 && needed <= 128 * 1024);
    let mut descriptor = vec![0u8; needed as usize];
    // SAFETY: The buffer remains writable for the requested byte count.
    let ok = unsafe {
        GetFileSecurityW(
            path.as_ptr(),
            fields,
            descriptor.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    assert_ne!(ok, 0, "{}", io::Error::last_os_error());
    descriptor.truncate(needed as usize);
    descriptor
}

// Synthetic, group-free principals exercise the file DACL without creating
// accounts or changing the tester's token. Also read as the actual file owner.
const READER: &str = "S-1-5-21-1-2-3-41201";
const DENIED: &str = "S-1-5-21-1-2-3-41202";

fn can_read(descriptor: &[u8], user: &str) -> bool {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        AUTHZ_ACCESS_REPLY, AUTHZ_ACCESS_REQUEST, AUTHZ_RM_FLAG_NO_AUDIT, AUTHZ_SKIP_TOKEN_GROUPS,
        AuthzAccessCheck, AuthzFreeContext, AuthzFreeResourceManager,
        AuthzInitializeContextFromSid, AuthzInitializeResourceManager, ConvertStringSidToSidW,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_READ_DATA;
    let user: Vec<_> = user.encode_utf16().chain(Some(0)).collect();
    let (mut manager, mut sid, mut context) = (null_mut(), null_mut(), null_mut());
    let mut status = u32::MAX;
    let mut access = 0;
    let request = AUTHZ_ACCESS_REQUEST {
        DesiredAccess: FILE_READ_DATA,
        ..Default::default()
    };
    let mut reply = AUTHZ_ACCESS_REPLY {
        ResultListLength: 1,
        GrantedAccessMask: &mut access,
        Error: &mut status,
        ..Default::default()
    };
    // SAFETY: The SID, self-relative descriptor and single-element result
    // buffers outlive the synchronous evaluation. No result handle is cached.
    unsafe {
        assert_ne!(ConvertStringSidToSidW(user.as_ptr(), &mut sid), 0);
        assert_ne!(
            AuthzInitializeResourceManager(
                AUTHZ_RM_FLAG_NO_AUDIT,
                None,
                None,
                None,
                null(),
                &mut manager
            ),
            0
        );
        assert_ne!(
            AuthzInitializeContextFromSid(
                AUTHZ_SKIP_TOKEN_GROUPS,
                sid,
                manager,
                null(),
                Default::default(),
                null(),
                &mut context
            ),
            0
        );
        let ok = AuthzAccessCheck(
            0,
            context,
            &request,
            null_mut(),
            descriptor.as_ptr().cast_mut().cast(),
            null(),
            0,
            &mut reply,
            null_mut(),
        );
        AuthzFreeContext(context);
        AuthzFreeResourceManager(manager);
        LocalFree(sid);
        assert_ne!(ok, 0);
    }
    assert!(
        matches!(status, 0 | ERROR_ACCESS_DENIED),
        "access check failed: {status}"
    );
    assert_eq!(status == 0, access & FILE_READ_DATA != 0);
    status == 0
}

// Set the descriptor at creation. Some constrained Windows profiles accept
// a later SetFileSecurityW but silently retain the inherited descriptor.
fn create_private_fixture(path: &Path) {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{CREATE_NEW, CreateFileW, FILE_GENERIC_WRITE};

    let path: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let rules: Vec<_> =
        format!("D:P(D;;0x1;;;{DENIED})(A;;0x1;;;{READER})(A;;FA;;;OW)(A;;FA;;;SY)")
            .encode_utf16()
            .chain(Some(0))
            .collect();
    let mut attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        ..Default::default()
    };
    // SAFETY: The buffers are terminated and live through CreateFileW.
    // Only the allocated descriptor is freed, and the File owns the handle.
    unsafe {
        assert_ne!(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                rules.as_ptr(),
                1,
                &mut attrs.lpSecurityDescriptor,
                std::ptr::null_mut(),
            ),
            0
        );
        let handle = CreateFileW(
            path.as_ptr(),
            FILE_GENERIC_WRITE,
            0,
            &attrs,
            CREATE_NEW,
            0,
            std::ptr::null_mut(),
        );
        LocalFree(attrs.lpSecurityDescriptor);
        assert_ne!(handle, INVALID_HANDLE_VALUE);
        drop(fs::File::from_raw_handle(handle));
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scenario {
    Success,
    ConcurrentEdit,
    FailedCompletion,
}

#[test]
fn approved_bytes_keep_original_access_and_retire_staging() {
    run_approved(Scenario::Success);
}

#[test]
fn stale_approval_preserves_competing_edit_and_staging() {
    run_approved(Scenario::ConcurrentEdit);
}

#[test]
fn failed_completion_requires_recovery_without_replaying_the_write() {
    run_approved(Scenario::FailedCompletion);
}

fn run_approved(scenario: Scenario) {
    use crate::mutation_transaction::{MutationTransactionRecord, MutationTransactionState};
    use approval_store::{ApprovalBinding, ApprovalScope, ApprovalStore, PendingApproval};
    let dir = Fixture::new();
    let source = dir.0.join("input.txt");
    let destination = dir.0.join("original.txt");
    create_private_fixture(&destination);
    fs::write(&source, b"approved").unwrap();
    fs::write(&destination, b"existing contents").unwrap();
    let sid = crate::local_control::current_process_sid().unwrap();
    let approvals = dir.0.join("approvals");
    let runtime = Arc::new(MutationRuntime::new(dir.0.join("runtime")).unwrap());
    let sessions = Arc::new(MutationSessionStore::new(&approvals, &sid).unwrap());
    let mut plane = ControlPlane::with_mutation_execution(
        PolicyEngine::new(),
        Audit {
            fail_completion: scenario == Scenario::FailedCompletion,
            ..Default::default()
        },
        NativeWindowsPlatform,
        sessions.clone(),
        runtime.clone(),
    );
    plane
        .register_agent(
            "agent".into(),
            dir.policy(&[Capability::FilePreviewRead, Capability::FileMutation]),
        )
        .unwrap();
    let preview = plane
        .dispatch(
            "agent".into(),
            request(AgentOperation::FilesystemPreview {
                action: Replace,
                source: Some(source.display().to_string()),
                destination: Some(destination.display().to_string()),
            }),
        )
        .data
        .unwrap();
    let receipt: PreviewReceipt =
        serde_json::from_value(preview["approval_receipt"].clone()).unwrap();
    assert!(receipt.eligible && preview["destination"].get("version").is_none());
    let draft = PendingApproval::reserve().unwrap();
    let staged = runtime
        .stage
        .stage_from_path(&source, &destination, &sid, draft.id())
        .unwrap();
    let id = &staged.artifact_id;
    let payload = runtime
        .stage
        .payload_path_for_runtime(id, &sid, draft.id())
        .unwrap();
    let original_acl = access_descriptor(&destination);
    let staged_acl = access_descriptor(&payload);
    assert!(can_read(&original_acl, READER));
    assert!(!can_read(&original_acl, DENIED));
    assert!(!can_read(&staged_acl, READER));
    assert_ne!(
        original_acl, staged_acl,
        "permission fixture must distinguish both files"
    );
    let adapter = aegis_windows::WindowsMutationAdapter::new();
    let original_identity = adapter.inspect_path(&destination).unwrap().unwrap();
    let mut binding = ApprovalBinding {
        agent_id: receipt.agent_id,
        user_sid: sid.clone(),
        plan_hash: receipt.plan_hash,
        action: receipt.action,
        source_path: receipt.source_path,
        destination_path: receipt.destination_path,
        source_identity: receipt.source_identity,
        destination_identity: receipt.destination_identity,
        staged_artifact_id: Some(id.clone()),
        staged_artifact_hash: Some(staged.content_hash.clone()),
        staged_artifact_len: Some(staged.byte_length),
        conflict: receipt.conflict,
        approval_level: receipt.approval_required,
        scope: ApprovalScope::ApprovedRoots,
        protected_os: receipt.protected_os,
    };
    assert!(approved_replacement_binding(&binding).is_err());
    bind_local_replacement(&dir.0, &staged, &mut binding).unwrap();
    assert!(bind_local_replacement(&dir.0, &staged, &mut binding).is_err());
    let mut store = ApprovalStore::load(&approvals).unwrap();
    let issued = draft
        .issue_persisted(&mut store, binding.clone(), now_unix_ms(), 60_000)
        .unwrap();
    let session = sessions
        .activate(&issued.id, &issued.secret, &binding, now_unix_ms())
        .unwrap();
    let operation = request(AgentOperation::FilesystemMutation {
        action: FilesystemMutationAction::Replace,
        source: binding.source_path,
        destination: binding.destination_path,
        session_id: Some(session.id.as_str().into()),
        staged_artifact_id: Some(id.clone()),
    });
    if scenario == Scenario::ConcurrentEdit {
        fs::write(&destination, b"competing content").unwrap();
        assert_eq!(
            adapter.inspect_path(&destination).unwrap().unwrap(),
            original_identity
        );
    }
    let result = plane.dispatch("agent".into(), operation.clone());
    let (state, error, bytes): (_, _, &[u8]) = match scenario {
        Scenario::Success => {
            assert_eq!(result.status, ResponseStatus::Ok, "{:?}", result.error);
            (MutationTransactionState::Committed, None, b"approved")
        }
        Scenario::ConcurrentEdit => {
            assert_error(result, "mutation_conflict");
            (
                MutationTransactionState::RecoveryNeeded,
                Some("mutation_conflict"),
                b"competing content",
            )
        }
        Scenario::FailedCompletion => {
            assert_error(result, "mutation_recovery_needed");
            (
                MutationTransactionState::RecoveryNeeded,
                Some("mutation_completion_audit_unavailable"),
                b"approved",
            )
        }
    };
    assert_ne!(
        plane.dispatch("agent".into(), operation).status,
        ResponseStatus::Ok
    );
    drop(plane);
    drop(runtime);
    let restarted = MutationRuntime::new(dir.0.join("runtime")).unwrap();
    let records: Vec<MutationTransactionRecord> = fs::read_dir(dir.0.join("runtime/transactions"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|s| s == "json"))
        .map(|path| serde_json::from_slice(&fs::read(path).unwrap()).unwrap())
        .collect();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].state, state);
    assert_eq!(records[0].error_code.as_deref(), error);
    assert_eq!(records[0].approval_id, issued.id);
    let pending = restarted.stage.get(id, &sid, &issued.id);
    if scenario == Scenario::ConcurrentEdit {
        assert_eq!(pending.unwrap(), staged);
        assert_eq!(fs::read(&payload).unwrap(), b"approved");
    } else {
        assert_eq!(pending, Err(StageError::NotFound));
        assert!(!payload.exists());
    }
    assert_eq!(fs::read(&destination).unwrap(), bytes);
    assert_eq!(
        adapter
            .inspect_path(&destination)
            .unwrap()
            .unwrap()
            .file_index,
        original_identity.file_index
    );
    let after = access_descriptor(&destination);
    assert!(can_read(&after, READER));
    assert!(!can_read(&after, DENIED));
    assert_eq!(after, original_acl, "original access rules changed");
}

#[test]
fn replacement_keeps_inherited_access_when_staging_is_private() {
    let dir = Fixture::new();
    let dest = dir.0.join("inherited");
    let payload = dir.0.join("private");
    fs::write(&dest, b"old").unwrap();
    create_private_fixture(&payload);
    fs::write(&payload, b"new").unwrap();
    let before = access_descriptor(&dest);
    let staged = access_descriptor(&payload);
    assert_ne!(before, staged);
    assert!(can_read(&staged, READER));
    assert!(!can_read(&before, READER));
    let adapter = aegis_windows::WindowsMutationAdapter::new();
    let expected = adapter.inspect_path(&dest).unwrap().unwrap();
    let version = adapter
        .replacement_version(&dir.0, &dest, &expected)
        .unwrap();
    adapter
        .apply(&MutationPlan {
            action: FilesystemMutationAction::Replace,
            approved_root: dir.0.clone(),
            source_path: None,
            destination_path: Some(dest.clone()),
            expected_source: None,
            expected_destination: Some(expected),
            staged_artifact_path: Some(payload.clone()),
            quarantine_path: None,
            replacement: Some(aegis_core::ReplacementBinding {
                destination_version: version,
                staged_file_index: adapter.inspect_path(&payload).unwrap().unwrap().file_index,
                staged_sha256: Sha256::digest(b"new").into(),
                staged_len: 3,
            }),
        })
        .unwrap();
    assert_eq!(fs::read(&dest).unwrap(), b"new");
    let after = access_descriptor(&dest);
    assert_eq!(after, before);
    assert!(!can_read(&after, READER));
    assert!(!payload.exists());
}
