//! Tests of input collection only. No persistent approval or activation.
use super::*;
use serde_json::json;

fn answers<'a>(values: &'a [&'a str]) -> impl FnMut(&str) -> io::Result<String> + 'a {
    let mut values = values.iter();
    move |label| {
        Ok(values
            .next()
            .unwrap_or_else(|| panic!("unexpected prompt: {label}"))
            .to_string())
    }
}

#[test]
fn detected_identity_cannot_be_replaced_by_input() {
    let sid = "S-1-5-21-100";
    for value in ["", "  ", sid] {
        assert_eq!(
            prompt_user_sid(&mut answers(&[value]), sid.into()).unwrap(),
            sid
        );
    }
    assert_eq!(
        prompt_user_sid(&mut answers(&[sid]), String::new()).unwrap(),
        sid
    );
    let mismatch = prompt_user_sid(&mut answers(&["S-1-5-21-200"]), sid.into()).unwrap_err();
    assert_eq!(mismatch.kind(), io::ErrorKind::PermissionDenied);
}

#[test]
fn invalid_scope_lifetime_and_artifact_size_stop_input_collection() {
    for values in [
        &["other"][..],
        &["approved_roots", "0"],
        &["approved_roots", "61"],
        &["broader_user_files", "invalid"],
    ] {
        let error = prompt_scope_and_lifetime(&mut answers(values)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
    assert!(parse_yes_no(" Y ").unwrap());
    assert!(!parse_yes_no("No").unwrap());
    assert!(parse_yes_no("maybe").is_err());
    let error =
        prompt_staged_artifact(&mut answers(&["artifact", "digest", "-1"]), "replace").unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn interactive_creation_binds_staged_content_and_requires_exact_confirmation() {
    let hash = "a".repeat(64);
    let digest = "b".repeat(64);
    let (binding, ttl) = read_interactive_approval(&mut answers(&[
        " agent-1 ",
        "",
        &hash,
        "create",
        " ",
        "file.txt",
        "",
        "missing",
        "",
        "user",
        "no",
        "approved_roots",
        "1",
        "artifact-1",
        &digest,
        "12",
    ]))
    .unwrap();
    assert_eq!(binding.agent_id, "agent-1");
    assert_eq!(binding.plan_hash, hash);
    assert_eq!(binding.action, "create");
    assert_eq!(binding.source_path, None);
    assert_eq!(binding.source_identity, None);
    assert_eq!(binding.destination_path.as_deref(), Some("file.txt"));
    assert_eq!(binding.destination_identity.as_deref(), Some("missing"));
    assert_eq!(binding.staged_artifact_id.as_deref(), Some("artifact-1"));
    assert_eq!(
        binding.staged_artifact_hash.as_deref(),
        Some(digest.as_str())
    );
    assert_eq!(binding.staged_artifact_len, Some(12));
    assert_eq!(binding.scope, ApprovalScope::ApprovedRoots);
    assert_eq!(ttl, 1);
    assert!(!confirm_approval(&binding, ttl, &mut answers(&["APPROVE wrong"])).unwrap());
    assert!(confirm_approval(&binding, ttl, &mut answers(&[&format!("APPROVE {hash}")])).unwrap());
}

fn receipt() -> serde_json::Value {
    json!({
        "agent_id": "agent-1", "plan_hash": "c".repeat(64), "action": "move",
        "source_path": "from", "destination_path": "to",
        "source_identity": "source-id", "destination_identity": "destination-id",
        "approval_required": "protected_os", "protected_os": true, "eligible": true
    })
}

#[test]
fn both_preview_formats_preserve_the_binding_without_prompting_for_an_artifact() {
    for document in [
        json!({"approval_receipt":receipt()}),
        json!({"data":{"approval_receipt":receipt()}}),
    ] {
        let bytes = serde_json::to_vec(&document).unwrap();
        let (binding, ttl) = read_preview_approval(
            bytes.as_slice(),
            &mut answers(&["", "broader_user_files", "60"]),
        )
        .unwrap();
        assert_eq!(binding.agent_id, "agent-1");
        assert_eq!(binding.plan_hash, "c".repeat(64));
        assert_eq!(binding.action, "move");
        assert_eq!(binding.source_path.as_deref(), Some("from"));
        assert_eq!(binding.destination_path.as_deref(), Some("to"));
        assert_eq!(binding.source_identity.as_deref(), Some("source-id"));
        assert_eq!(
            binding.destination_identity.as_deref(),
            Some("destination-id")
        );
        assert_eq!(binding.approval_level, "protected_os");
        assert!(binding.protected_os);
        assert_eq!(binding.scope, ApprovalScope::BroaderUserFiles);
        assert_eq!(binding.staged_artifact_id, None);
        assert_eq!(ttl, 60);
    }
}

#[test]
fn unusable_previews_never_reach_identity_or_confirmation_prompts() {
    for (field, value) in [
        ("eligible", json!(false)),
        ("conflict", json!("already_exists")),
    ] {
        let mut data = receipt();
        data[field] = value;
        let bytes = serde_json::to_vec(&json!({"approval_receipt": data})).unwrap();
        let error = read_preview_approval(bytes.as_slice(), &mut answers(&[])).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
    for invalid in ["{", "{}", r#"{"approval_receipt":{}}"#] {
        assert!(read_preview_approval(invalid.as_bytes(), &mut answers(&[])).is_err());
    }
}
