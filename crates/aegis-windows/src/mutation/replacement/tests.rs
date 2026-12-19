use super::*;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("aegis-txf-{}-{nanos}-{id}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::write(root.join("target"), b"old").unwrap();
        fs::write(root.join("stage"), b"new").unwrap();
        Self(root)
    }

    fn plan(&self) -> MutationPlan {
        plan_for(&self.0)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn plan_for(root: &Path) -> MutationPlan {
    let dest = root.join("target");
    let stage = root.join("stage");
    let adapter = WindowsMutationAdapter::new();
    let id = adapter.inspect_path(&dest).unwrap().unwrap();
    let staged = fs::read(&stage).unwrap();
    let replacement = ReplacementBinding {
        destination_version: adapter.replacement_version(root, &dest, &id).unwrap(),
        staged_file_index: adapter.inspect_path(&stage).unwrap().unwrap().file_index,
        staged_len: staged.len() as u64,
        staged_sha256: Sha256::digest(&staged).into(),
    };
    MutationPlan {
        action: FilesystemMutationAction::Replace,
        approved_root: root.to_owned(),
        destination_path: Some(dest),
        expected_destination: Some(id),
        staged_artifact_path: Some(stage),
        expected_source: None,
        source_path: None,
        quarantine_path: None,
        replacement: Some(replacement),
    }
}

fn run_with(plan: &MutationPlan, action: impl FnOnce() -> Result<()>) -> Result<()> {
    run(
        plan,
        plan.destination_path.as_deref().unwrap(),
        plan.expected_destination.as_ref().unwrap(),
        action,
    )
}

#[test]
fn rejects_same_length_edits_to_either_file_and_missing_binding() {
    let dir = Fixture::new();
    let adapter = WindowsMutationAdapter::new();
    for (name, previous) in [("target", b"old"), ("stage", b"new")] {
        let plan = dir.plan();
        let path = dir.0.join(name);
        let modified = fs::metadata(&path).unwrap().modified().unwrap();
        fs::write(&path, b"alt").unwrap();
        OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(modified)
            .unwrap();
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), modified);
        assert_eq!(adapter.apply(&plan).unwrap_err().code, "identity_changed");
        assert_eq!(fs::read(&path).unwrap(), b"alt");
        fs::write(path, previous).unwrap();
    }
    let mut plan = dir.plan();
    plan.replacement = None;
    assert_eq!(
        adapter.apply(&plan).unwrap_err().code,
        "approval_binding_mismatch"
    );
    assert_eq!(fs::read(dir.0.join("target")).unwrap(), b"old");
    assert_eq!(fs::read(dir.0.join("stage")).unwrap(), b"new");
}

#[test]
fn native_hard_link_refusal() {
    let dir = Fixture::new();
    let plan = dir.plan();
    fs::hard_link(dir.0.join("target"), dir.0.join("alias")).unwrap();
    assert_eq!(
        WindowsMutationAdapter::new().apply(&plan).unwrap_err().code,
        "replacement_unsupported_file"
    );
    assert_eq!(fs::read(dir.0.join("alias")).unwrap(), b"old");
}

#[test]
fn refuses_multiple_links_named_streams_and_oversized_files() {
    let dir = Fixture::new();
    let root = approved_root(&dir.0).unwrap();
    let mut item = observe_path(&dir.0.join("target")).unwrap().unwrap();
    assert!(validate_observation(&item, &root).is_ok());
    item.links = 2;
    assert_eq!(
        validate_observation(&item, &root).unwrap_err().code,
        "replacement_unsupported_file"
    );
    item.links = 1;
    item.identity.byte_length = MAX_BYTES + 1;
    assert!(validate_observation(&item, &root).is_err());
    assert!(check_path(&dir.0.join("target:stream")).is_err());
}

#[test]
fn abort_after_preparation_preserves_both_files_and_permissions() {
    let dir = Fixture::new();
    let plan = dir.plan();
    let failed = run_with(&plan, || Err(error("test_stop")));
    assert_eq!(failed.unwrap_err().code, "test_stop");
    assert_eq!(dir.plan(), plan);
    assert_eq!(fs::read(dir.0.join("target")).unwrap(), b"old");
    assert_eq!(fs::read(dir.0.join("stage")).unwrap(), b"new");
}

#[test]
fn two_approved_writers_cannot_commit_the_same_version() {
    let dir = Fixture::new();
    let first = dir.plan();
    let mut second = first.clone();
    let other = dir.0.join("second");
    fs::write(&other, b"alt").unwrap();
    second.staged_artifact_path = Some(other.clone());
    second.replacement.as_mut().unwrap().staged_file_index = WindowsMutationAdapter::new()
        .inspect_path(&other)
        .unwrap()
        .unwrap()
        .file_index;
    second.replacement.as_mut().unwrap().staged_sha256 = Sha256::digest(b"alt").into();
    run_with(&first, || {
        assert_eq!(
            run_with(&second, || Ok(())).unwrap_err().code,
            "destination_conflict"
        );
        Ok(())
    })
    .unwrap();
    assert_eq!(
        WindowsMutationAdapter::new()
            .apply(&second)
            .unwrap_err()
            .code,
        "identity_changed"
    );
    assert_eq!(fs::read(dir.0.join("target")).unwrap(), b"new");
    assert_eq!(fs::read(&other).unwrap(), b"alt");
}

// The child receives only a generated fixture name, never a caller-supplied
// absolute path. A designated exit code proves that the exact child test ran.
fn child(dir: &Fixture, mode: &str, code: i32) {
    let result = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "mutation::replacement::tests::transaction_child",
            "--nocapture",
        ])
        .env("AEGIS_TXF_TEST_ROOT", dir.0.file_name().unwrap())
        .env("AEGIS_TXF_TEST_MODE", mode)
        .output()
        .unwrap();
    assert_eq!(
        result.status.code(),
        Some(code),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn transaction_child() {
    let Ok(name) = std::env::var("AEGIS_TXF_TEST_ROOT") else {
        return;
    };
    let suffix = name.strip_prefix("aegis-txf-").unwrap();
    assert!(suffix.bytes().all(|b| b.is_ascii_digit() || b == b'-'));
    let root = std::env::temp_dir().join(name);
    assert_eq!(
        root.canonicalize().unwrap().parent(),
        Some(std::env::temp_dir().canonicalize().unwrap().as_path())
    );
    let path = root.join("target");
    match std::env::var("AEGIS_TXF_TEST_MODE").unwrap().as_str() {
        "crash" => {
            let plan = plan_for(&root);
            run_with(&plan, || std::process::exit(71)).unwrap();
            panic!("transaction never reached the interruption point")
        }
        "directory" => {
            fs::rename(root.join("nested"), root.join("moved")).unwrap_err();
            std::process::exit(74);
        }
        "permissions" => {
            let conflict = set_fixture_rules(&path).unwrap_err();
            let code = conflict.raw_os_error().unwrap() as u32;
            assert!(
                matches!(code, ERROR_SHARING_VIOLATION | ERROR_TRANSACTIONAL_CONFLICT),
                "unexpected security conflict {code}"
            );
            std::process::exit(73);
        }
        "compete" => {
            let competitor = root.join("competitor");
            fs::write(&competitor, b"alt").unwrap();
            for attempt in [
                fs::write(&path, b"alt"),
                fs::rename(&competitor, &path),
                fs::remove_file(&path),
            ] {
                let code = attempt.unwrap_err().raw_os_error().unwrap() as u32;
                assert!(
                    matches!(code, ERROR_SHARING_VIOLATION | ERROR_TRANSACTIONAL_CONFLICT),
                    "unexpected conflict {code}"
                );
            }
            std::process::exit(72);
        }
        _ => panic!("unknown mode"),
    }
}

#[test]
fn independent_process_cannot_write_swap_or_delete_at_commit() {
    let dir = Fixture::new();
    let plan = dir.plan();
    run_with(&plan, || {
        child(&dir, "compete", 72);
        Ok(())
    })
    .unwrap();
    assert_eq!(fs::read(dir.0.join("target")).unwrap(), b"new");
    assert_eq!(fs::read(dir.0.join("competitor")).unwrap(), b"alt");
}

#[test]
fn process_exit_before_commit_rolls_back_both_files() {
    let dir = Fixture::new();
    let plan = dir.plan();
    child(&dir, "crash", 71);
    assert_eq!(dir.plan(), plan);
    assert_eq!(fs::read(dir.0.join("target")).unwrap(), b"old");
    assert_eq!(fs::read(dir.0.join("stage")).unwrap(), b"new");
}

#[test]
fn empty_and_multi_buffer_payloads_preserve_the_same_file() {
    for contents in [Vec::new(), vec![23; 131_073]] {
        let dir = Fixture::new();
        fs::write(dir.0.join("stage"), &contents).unwrap();
        let plan = dir.plan();
        WindowsMutationAdapter::new().apply(&plan).unwrap();
        assert_eq!(fs::read(dir.0.join("target")).unwrap(), contents);
        assert!(!dir.0.join("stage").exists());
    }
}

#[test]
fn stale_access_fingerprint_or_an_active_writer_blocks_commit() {
    let dir = Fixture::new();
    let mut plan = dir.plan();
    let path = dir.0.join("target");
    let mut file = read_locked(&path).unwrap();
    let mut rules = access_rules(&file).unwrap();
    // Same file ID and bytes, different security information at approval.
    rules.push(0);
    let stale = version(
        &mut file,
        plan.expected_destination.as_ref().unwrap(),
        &rules,
    )
    .unwrap();
    drop(file);
    let writer = OpenOptions::new().write(true).open(&path).unwrap();
    assert_eq!(
        run_with(&plan, || Ok(())).unwrap_err().code,
        "destination_conflict"
    );
    drop(writer);
    plan.replacement.as_mut().unwrap().destination_version = stale;
    assert_eq!(
        WindowsMutationAdapter::new().apply(&plan).unwrap_err().code,
        "identity_changed"
    );
    assert_eq!(fs::read(path).unwrap(), b"old");
    assert_eq!(fs::read(dir.0.join("stage")).unwrap(), b"new");
}

#[test]
fn equal_payload_bytes_at_a_reused_name_do_not_authorize_deletion() {
    let dir = Fixture::new();
    let plan = dir.plan();
    let stage = dir.0.join("stage");
    fs::rename(&stage, dir.0.join("original-stage")).unwrap();
    fs::write(&stage, b"new").unwrap();
    assert_eq!(
        WindowsMutationAdapter::new().apply(&plan).unwrap_err().code,
        "identity_changed"
    );
    assert_eq!(fs::read(&stage).unwrap(), b"new");
    assert_eq!(fs::read(dir.0.join("target")).unwrap(), b"old");
}

#[test]
fn access_descriptor_requires_permission_to_read_security() {
    let dir = Fixture::new();
    let plan = dir.plan();
    let restricted = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .open(dir.0.join("target"))
        .unwrap();
    assert_eq!(
        access_rules(&restricted).unwrap_err().code,
        "replacement_permissions_unavailable"
    );
    drop(restricted);
    assert_eq!(dir.plan(), plan);
}

// Change only the disposable fixture. The allowed owner keeps full control
// for cleanup. Do not accept a denied fixture setup as proof of exclusion.
fn set_fixture_rules(path: &Path) -> std::io::Result<()> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SE_FILE_OBJECT, SetSecurityInfo,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_DAC};
    let file = OpenOptions::new()
        .access_mode(WRITE_DAC | READ_CONTROL)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let rules: Vec<_> = "D:P(D;;0x1;;;S-1-5-21-1-2-3-41202)(A;;FA;;;OW)(A;;FA;;;SY)"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut attrs = null_mut();
    // SAFETY: The UTF-16 buffer and file handle remain valid through the call.
    // Capture any error before freeing the returned allocation.
    unsafe {
        assert_ne!(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                rules.as_ptr(),
                1,
                &mut attrs,
                null_mut()
            ),
            0
        );
        let (mut present, mut dacl, mut defaulted) = (0, null_mut(), 0);
        assert_ne!(
            GetSecurityDescriptorDacl(attrs, &mut present, &mut dacl, &mut defaulted),
            0
        );
        assert!(present != 0 && !dacl.is_null());
        let err = SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            null_mut(),
        );
        LocalFree(attrs);
        if err != 0 {
            return Err(std::io::Error::from_raw_os_error(err as i32));
        }
    }
    Ok(())
}

#[test]
fn prior_permission_edit_invalidates_the_approval() {
    let dir = Fixture::new();
    let path = dir.0.join("target");
    let before = dir.plan();
    set_fixture_rules(&path).expect("this check requires a writable fixture DACL");
    let changed = dir.plan();
    assert!(
        before.replacement != changed.replacement,
        "fixture did not change permissions"
    );
    assert_eq!(before.expected_destination, changed.expected_destination);
    assert_eq!(
        WindowsMutationAdapter::new()
            .apply(&before)
            .unwrap_err()
            .code,
        "identity_changed"
    );
    assert_eq!(dir.plan(), changed);
    assert_eq!(fs::read(&path).unwrap(), b"old");
}

#[test]
fn independent_permission_edit_is_blocked_during_commit() {
    let fresh = Fixture::new();
    let original = access_rules(&read_locked(&fresh.0.join("target")).unwrap()).unwrap();
    run_with(&fresh.plan(), || {
        child(&fresh, "permissions", 73);
        Ok(())
    })
    .unwrap();
    assert_eq!(fs::read(fresh.0.join("target")).unwrap(), b"new");
    assert_eq!(
        access_rules(&read_locked(&fresh.0.join("target")).unwrap()).unwrap(),
        original
    );
}

#[test]
fn destination_ancestors_stay_pinned_until_commit() {
    let dir = Fixture::new();
    let nested = dir.0.join("nested");
    let moved = dir.0.join("moved");
    let parent = nested.join("inner");
    fs::create_dir_all(&parent).unwrap();
    for name in ["target", "stage"] {
        fs::rename(dir.0.join(name), parent.join(name)).unwrap();
    }
    let mut plan = plan_for(&parent);
    plan.approved_root = dir.0.clone();
    run_with(&plan, || {
        child(&dir, "directory", 74);
        Ok(())
    })
    .unwrap();
    assert!(!moved.exists());
    assert_eq!(fs::read(parent.join("target")).unwrap(), b"new");
    fs::rename(&nested, &moved).expect("the same rename should succeed after commit");
}

#[test]
fn content_preserving_save_invalidates_the_old_version() {
    let dir = Fixture::new();
    let target = dir.0.join("target");
    let plan = dir.plan();
    let old_time = UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    OpenOptions::new()
        .write(true)
        .open(&target)
        .unwrap()
        .set_modified(old_time)
        .unwrap();
    let updated = dir.plan();
    assert_eq!(updated.expected_destination, plan.expected_destination);
    assert_ne!(updated.replacement, plan.replacement);
    assert_eq!(
        WindowsMutationAdapter::new().apply(&plan).unwrap_err().code,
        "identity_changed"
    );
    assert_eq!(fs::read(target).unwrap(), b"old");
    assert_eq!(fs::read(dir.0.join("stage")).unwrap(), b"new");
}
