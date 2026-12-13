use super::*;
use crate::environment_manager::RestartRequirement;
use crate::package_management::{
    InstallScope, PackageIdentity, PackageSource, RollbackPolicy, SignatureEvidence,
    SignatureExpectation,
};
use crate::process_execution::ProcessSpec;
use sha2::{Digest, Sha256};
use std::path::Path;

// Use the manifest as an inert payload. Only the test harness itself is launched,
// with an option that exits without running any tests or installing anything.
fn fixture() -> (PackagePlan, PackageEvidence) {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let identity = PackageIdentity::new("Example", "Test Publisher", "1.0", "x64").unwrap();
    let signature = SignatureExpectation::new("Test Publisher", "TEST-KEY").unwrap();
    let evidence = PackageEvidence {
        identity: identity.clone(),
        signature: SignatureEvidence::Trusted {
            publisher: signature.publisher.clone(),
            thumbprint: signature.thumbprint.clone(),
        },
        dependencies_satisfied: true,
    };
    let mut installer = ProcessSpec::new(std::env::current_exe().unwrap());
    installer.args.push("--help".into());
    let plan = PackagePlan {
        identity,
        expected_sha256: format!("{:x}", Sha256::digest(std::fs::read(&source).unwrap())),
        source: PackageSource::LocalFile(source),
        installer,
        scope: InstallScope::User,
        signature,
        dependencies: Vec::new(),
        environment: None,
        restart_requirement: RestartRequirement::None,
        rollback: RollbackPolicy::Required,
    };
    (plan, evidence)
}

#[test]
fn failed_install_reports_rollback_required() {
    let outcome = ManagementOutcome::failed_requires_rollback("installer failed");
    assert!(outcome.process_result().is_none());
    assert_eq!(
        outcome.rollback_state(),
        &RollbackState::Required {
            reason: "installer failed".into(),
        }
    );
}

#[test]
fn dry_run_verifies_payload_without_launching_the_process() {
    let (mut plan, evidence) = fixture();
    // A file cannot be used as a working directory. Only a real spawn will fail.
    plan.installer.working_directory = Some(plan.installer.executable.clone());
    let verified = ManagementBoundary::dry_run(&plan, &evidence).unwrap();
    assert_eq!(verified.source_sha256, plan.expected_sha256);
    assert!(verified.identity_matches && verified.hash_matches && verified.signature_valid);
    let approval = ManagementBoundary::approval_for_policy();
    assert!(matches!(
        ManagementBoundary::execute(&plan, &evidence, &approval),
        Err(ManagementError::Process(ProcessExecutionError::Spawn(_)))
    ));
}

#[test]
fn approval_does_not_bypass_signature_or_hash_verification() {
    let (mut plan, mut evidence) = fixture();
    let approval = ManagementBoundary::approval_for_policy();
    let digest = std::mem::replace(&mut plan.expected_sha256, "00".repeat(32));
    assert_eq!(
        ManagementBoundary::execute(&plan, &evidence, &approval),
        Err(ManagementError::Package(PackageError::HashMismatch))
    );
    plan.expected_sha256 = digest;
    evidence.signature = SignatureEvidence::Missing;
    assert_eq!(
        ManagementBoundary::execute(&plan, &evidence, &approval),
        Err(ManagementError::Package(PackageError::UnsignedPayload))
    );
}

#[test]
fn machine_scope_requires_approval_and_success_preserves_process_result() {
    let (mut plan, evidence) = fixture();
    plan.scope = InstallScope::Machine;
    assert_eq!(
        ManagementBoundary::dry_run(&plan, &evidence),
        Err(ManagementError::Package(
            PackageError::MachineScopeApprovalRequired
        ))
    );
    let approval = ManagementBoundary::approval_for_policy();
    let outcome = ManagementBoundary::execute(&plan, &evidence, &approval).unwrap();
    assert_eq!(outcome.rollback_state(), &RollbackState::NotRequired);
    let process = outcome.process_result().unwrap();
    assert!(process.success);
    assert_eq!(process.exit_code, Some(0));
    assert!(!process.stdout.is_empty());
}

#[test]
fn nonzero_exit_preserves_failure_and_requires_rollback() {
    let (mut plan, evidence) = fixture();
    plan.installer.args = vec!["--invalid-test-harness-option".into()];
    let approval = ManagementBoundary::approval_for_policy();
    let outcome = ManagementBoundary::execute(&plan, &evidence, &approval).unwrap();
    let process = outcome.process_result().unwrap();
    assert!(!process.success);
    assert!(process.exit_code.is_some_and(|code| code != 0));
    assert!(!process.timed_out && !process.cancelled);
    assert!(
        matches!(outcome.rollback_state(), RollbackState::Required { reason } if !reason.is_empty())
    );
}
