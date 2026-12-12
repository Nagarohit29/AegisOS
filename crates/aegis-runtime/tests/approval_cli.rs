mod support;

use aegis_core::now_unix_ms;
use aegis_runtime::approval_store::{ApprovalBinding, ApprovalScope, ApprovalStore};
use std::fs;
use std::process::Output;
use support::Profile;

impl Profile {
    fn approval(&self, args: &[&str], input: Option<&str>) -> Output {
        self.cli(&[&["approval"][..], args].concat(), input)
    }

    fn assert_refused(&self, args: &[&str]) {
        let output = self.approval(args, None);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty(), "unexpected approval prompt");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("approval handoff unavailable"),
            "expected a refusal before reading inputs or contacting the gateway"
        );
    }
}

#[test]
fn disabled_gateway_refuses_issue_before_reading_inputs_or_creating_state() {
    let profile = Profile::new();
    profile.assert_refused(&["issue", "--preview-file", ""]);
    profile.assert_refused(&["issue"]);
    assert!(fs::read_dir(&profile.0).unwrap().next().is_none());
}

#[test]
fn disabled_gateway_preserves_legacy_approval_for_list_and_revoke() {
    let profile = Profile::new();
    let directory = profile.0.join("AegisOS").join("approvals");
    let binding = ApprovalBinding {
        agent_id: "agent-1".into(),
        user_sid: "S-1-5-21-100".into(),
        plan_hash: "a".repeat(64),
        action: "move".into(),
        source_path: Some(r"C:\approved\source.txt".into()),
        destination_path: Some(r"C:\approved\destination.txt".into()),
        source_identity: Some("source-volume-1-file-2".into()),
        destination_identity: Some("destination-volume-1-missing".into()),
        staged_artifact_id: None,
        staged_artifact_hash: None,
        staged_artifact_len: None,
        conflict: None,
        approval_level: "user".into(),
        scope: ApprovalScope::ApprovedRoots,
        protected_os: false,
    };
    let mut store = ApprovalStore::load(&directory).unwrap();
    let id = store
        .issue_persisted(binding, now_unix_ms(), 60_000)
        .unwrap()
        .id;
    profile.assert_refused(&["activate", &id]);
    assert_eq!(
        ApprovalStore::load(&directory).unwrap().list(),
        store.list()
    );
    let listed = profile.approval(&["list"], None);
    assert!(listed.status.success() && String::from_utf8_lossy(&listed.stdout).contains(&id));
    let cancelled = profile.approval(&["revoke", &id], Some("cancel\n"));
    assert!(cancelled.status.success());
    assert!(String::from_utf8_lossy(&cancelled.stdout).contains("Revocation cancelled."));
    assert_eq!(
        ApprovalStore::load(&directory).unwrap().list(),
        store.list()
    );

    let revoked = profile.approval(&["revoke", &id], Some(&format!("REVOKE {id}\n")));
    assert!(revoked.status.success());
    assert!(ApprovalStore::load(&directory).unwrap().list().is_empty());
}
