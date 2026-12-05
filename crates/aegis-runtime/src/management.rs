use crate::package_management::{
    PackageApproval, PackageError, PackageEvidence, PackagePlan, VerificationResult,
    package_approval_for_policy,
};
use crate::process_execution::{ProcessExecutionError, ProcessResult};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollbackState {
    NotRequired,
    Required { reason: String },
    Completed,
    Failed { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagementOutcome {
    process: Option<ProcessResult>,
    rollback: RollbackState,
}

impl ManagementOutcome {
    pub fn failed_requires_rollback(reason: impl Into<String>) -> Self {
        Self {
            process: None,
            rollback: RollbackState::Required {
                reason: reason.into(),
            },
        }
    }

    pub fn rollback_state(&self) -> &RollbackState {
        &self.rollback
    }

    pub fn process_result(&self) -> Option<&ProcessResult> {
        self.process.as_ref()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManagementError {
    Package(PackageError),
    ApprovalRequired,
    Process(ProcessExecutionError),
}

pub struct ManagementBoundary;

impl ManagementBoundary {
    pub fn dry_run(
        plan: &PackagePlan,
        evidence: &PackageEvidence,
    ) -> Result<VerificationResult, ManagementError> {
        plan.verify(evidence).map_err(ManagementError::Package)
    }

    #[allow(dead_code)]
    pub(crate) fn approval_for_policy() -> PackageApproval {
        package_approval_for_policy()
    }

    pub fn execute(
        plan: &PackagePlan,
        evidence: &PackageEvidence,
        approval: &PackageApproval,
    ) -> Result<ManagementOutcome, ManagementError> {
        plan.verify_with_approval(evidence, approval)
            .map_err(ManagementError::Package)?;
        let process = plan.installer.run().map_err(ManagementError::Process)?;
        if process.success {
            Ok(ManagementOutcome {
                process: Some(process),
                rollback: RollbackState::NotRequired,
            })
        } else {
            Ok(ManagementOutcome {
                process: Some(process),
                rollback: RollbackState::Required {
                    reason: "installer did not complete successfully".into(),
                },
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_install_reports_rollback_required() {
        let outcome = ManagementOutcome::failed_requires_rollback("installer failed");
        assert_eq!(
            outcome.rollback_state(),
            &RollbackState::Required {
                reason: "installer failed".into(),
            }
        );
    }
}
