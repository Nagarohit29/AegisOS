use crate::environment_manager::{EnvironmentChangePlan, EnvironmentScope, RestartRequirement};
use crate::process_execution::{ProcessExecutionError, ProcessSpec};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_INSTALLER_ARGUMENTS: usize = 64;
const MAX_INSTALLER_ARGUMENT_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageIdentity {
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub architecture: String,
}

impl PackageIdentity {
    pub fn new(
        name: impl Into<String>,
        publisher: impl Into<String>,
        version: impl Into<String>,
        architecture: impl Into<String>,
    ) -> Result<Self, PackageError> {
        let identity = Self {
            name: name.into(),
            publisher: publisher.into(),
            version: version.into(),
            architecture: architecture.into(),
        };
        identity.validate()?;
        Ok(identity)
    }

    fn validate(&self) -> Result<(), PackageError> {
        if [
            &self.name,
            &self.publisher,
            &self.version,
            &self.architecture,
        ]
        .iter()
        .any(|value| value.trim().is_empty() || value.contains('\0'))
        {
            return Err(PackageError::AmbiguousIdentity);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageSource {
    LocalFile(PathBuf),
}

impl PackageSource {
    fn path(&self) -> &Path {
        match self {
            Self::LocalFile(path) => path,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallScope {
    User,
    Machine,
    Service(String),
}

impl InstallScope {
    fn requires_high_risk_approval(&self) -> bool {
        matches!(self, Self::Machine | Self::Service(_))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureExpectation {
    pub publisher: String,
    pub thumbprint: String,
}

impl SignatureExpectation {
    pub fn new(
        publisher: impl Into<String>,
        thumbprint: impl Into<String>,
    ) -> Result<Self, PackageError> {
        let expectation = Self {
            publisher: publisher.into(),
            thumbprint: thumbprint.into(),
        };
        if expectation.publisher.trim().is_empty()
            || expectation.thumbprint.trim().is_empty()
            || expectation.publisher.contains('\0')
            || expectation.thumbprint.contains('\0')
        {
            return Err(PackageError::SignatureExpectationRequired);
        }
        Ok(expectation)
    }

    fn validate(&self) -> Result<(), PackageError> {
        Self::new(&self.publisher, &self.thumbprint).map(|_| ())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dependency {
    pub name: String,
    pub minimum_version: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackPolicy {
    Required,
    NotAvailable,
}

#[derive(Debug, Clone)]
pub struct PackagePlan {
    pub identity: PackageIdentity,
    pub source: PackageSource,
    pub installer: ProcessSpec,
    pub scope: InstallScope,
    pub expected_sha256: String,
    pub signature: SignatureExpectation,
    pub dependencies: Vec<Dependency>,
    pub environment: Option<EnvironmentChangePlan>,
    pub restart_requirement: RestartRequirement,
    pub rollback: RollbackPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureEvidence {
    Missing,
    Unavailable(String),
    Trusted {
        publisher: String,
        thumbprint: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageEvidence {
    pub identity: PackageIdentity,
    pub signature: SignatureEvidence,
    pub dependencies_satisfied: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationResult {
    pub identity_matches: bool,
    pub hash_matches: bool,
    pub signature_valid: bool,
    pub dependencies_satisfied: bool,
    pub source_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageError {
    AmbiguousIdentity,
    SourceMustBeAbsolute,
    SourceUnavailable,
    InvalidHash,
    InstallerArgumentsUnbounded,
    SignatureExpectationRequired,
    PublisherMismatch,
    VersionMismatch,
    ArchitectureMismatch,
    UnsignedPayload,
    SignatureUnverifiable,
    SignatureMismatch,
    NameMismatch,
    MissingDependency,
    HashMismatch,
    ShellExecutionNotAllowed,
    MachineScopeApprovalRequired,
    InvalidServiceScope,
    EnvironmentScopeMismatch,
    Io(String),
    Process(ProcessExecutionError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageApproval {
    _private: (),
}

impl PackagePlan {
    pub fn validate(&self) -> Result<(), PackageError> {
        self.validate_inner(false)
    }

    pub(crate) fn validate_with_approval(
        &self,
        _approval: &PackageApproval,
    ) -> Result<(), PackageError> {
        self.validate_inner(true)
    }

    fn validate_inner(&self, high_risk_approved: bool) -> Result<(), PackageError> {
        self.identity.validate()?;
        let source = self.source.path();
        if !source.is_absolute() {
            return Err(PackageError::SourceMustBeAbsolute);
        }
        if !source.is_file() {
            return Err(PackageError::SourceUnavailable);
        }
        validate_hash(&self.expected_sha256)?;
        self.signature.validate()?;
        self.installer.validate().map_err(PackageError::Process)?;
        if self.installer.args.len() > MAX_INSTALLER_ARGUMENTS
            || self
                .installer
                .args
                .iter()
                .any(|argument| argument.len() > MAX_INSTALLER_ARGUMENT_BYTES)
        {
            return Err(PackageError::InstallerArgumentsUnbounded);
        }
        if is_shell_executable(&self.installer.executable) {
            return Err(PackageError::ShellExecutionNotAllowed);
        }
        match &self.scope {
            InstallScope::Service(name) if name.trim().is_empty() || name.contains('\0') => {
                return Err(PackageError::InvalidServiceScope);
            }
            scope if scope.requires_high_risk_approval() && !high_risk_approved => {
                return Err(PackageError::MachineScopeApprovalRequired);
            }
            _ => {}
        }
        if let Some(environment) = &self.environment {
            let expected_scope = match &self.scope {
                InstallScope::User => EnvironmentScope::User,
                InstallScope::Machine => EnvironmentScope::Machine,
                InstallScope::Service(name) => EnvironmentScope::Service(name.clone()),
            };
            if environment.scope != expected_scope {
                return Err(PackageError::EnvironmentScopeMismatch);
            }
        }
        Ok(())
    }

    pub fn verify(&self, evidence: &PackageEvidence) -> Result<VerificationResult, PackageError> {
        self.validate()?;
        self.verify_inner(evidence)
    }

    pub(crate) fn verify_with_approval(
        &self,
        evidence: &PackageEvidence,
        approval: &PackageApproval,
    ) -> Result<VerificationResult, PackageError> {
        self.validate_with_approval(approval)?;
        self.verify_inner(evidence)
    }

    fn verify_inner(&self, evidence: &PackageEvidence) -> Result<VerificationResult, PackageError> {
        if evidence.identity.name != self.identity.name {
            return Err(PackageError::NameMismatch);
        }
        if evidence.identity.publisher != self.identity.publisher {
            return Err(PackageError::PublisherMismatch);
        }
        if evidence.identity.version != self.identity.version {
            return Err(PackageError::VersionMismatch);
        }
        if evidence.identity.architecture != self.identity.architecture {
            return Err(PackageError::ArchitectureMismatch);
        }
        let signature_valid = match &evidence.signature {
            SignatureEvidence::Missing => return Err(PackageError::UnsignedPayload),
            SignatureEvidence::Unavailable(_) => return Err(PackageError::SignatureUnverifiable),
            SignatureEvidence::Trusted {
                publisher,
                thumbprint,
            } => {
                if publisher != &self.signature.publisher
                    || thumbprint != &self.signature.thumbprint
                {
                    return Err(PackageError::SignatureMismatch);
                }
                true
            }
        };
        if !self.dependencies.is_empty() && !evidence.dependencies_satisfied {
            return Err(PackageError::MissingDependency);
        }
        let source_sha256 = hash_file(self.source.path()).map_err(PackageError::Io)?;
        if !source_sha256.eq_ignore_ascii_case(&self.expected_sha256) {
            return Err(PackageError::HashMismatch);
        }
        Ok(VerificationResult {
            identity_matches: evidence.identity == self.identity,
            hash_matches: true,
            signature_valid,
            dependencies_satisfied: evidence.dependencies_satisfied,
            source_sha256,
        })
    }

    pub fn plan_digest(&self) -> String {
        let mut hasher = Sha256::new();
        for value in [
            &self.identity.name,
            &self.identity.publisher,
            &self.identity.version,
            &self.identity.architecture,
            &self.expected_sha256,
            &self.signature.publisher,
            &self.signature.thumbprint,
        ] {
            hasher.update(value.as_bytes());
            hasher.update([0]);
        }
        hasher.update(self.installer.executable.to_string_lossy().as_bytes());
        hasher.update([0]);
        hasher.update(self.source.path().to_string_lossy().as_bytes());
        hasher.update([0]);
        hasher.update(format!("{:?}", self.scope).as_bytes());
        hasher.update([0]);
        hasher.update(format!("{:?}", self.restart_requirement).as_bytes());
        hasher.update([0]);
        hasher.update(format!("{:?}", self.rollback).as_bytes());
        hasher.update([0]);
        for dependency in &self.dependencies {
            hasher.update(dependency.name.as_bytes());
            hasher.update([0]);
            hasher.update(dependency.minimum_version.as_bytes());
            hasher.update([0]);
        }
        if let Some(environment) = &self.environment {
            hasher.update(format!("{:?}", environment.scope).as_bytes());
            hasher.update([0]);
            for change in &environment.changes {
                hasher.update(change.name.as_bytes());
                hasher.update([0]);
                if let Some(value) = &change.value {
                    hasher.update(value.value().as_bytes());
                    hasher.update([value.is_secret() as u8]);
                } else {
                    hasher.update([1]);
                }
                hasher.update([0]);
            }
        }
        for argument in &self.installer.args {
            hasher.update(argument.as_bytes());
            hasher.update([0]);
        }
        hex_digest(hasher.finalize())
    }
}

fn is_shell_executable(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    matches!(
        name.as_str(),
        "cmd.exe" | "command.com" | "powershell.exe" | "pwsh.exe" | "sh" | "bash" | "zsh" | "fish"
    ) || matches!(path.extension().and_then(|value| value.to_str()), Some(ext) if ext.eq_ignore_ascii_case("bat") || ext.eq_ignore_ascii_case("cmd"))
}

#[allow(dead_code)]
pub(crate) fn package_approval_for_policy() -> PackageApproval {
    PackageApproval { _private: () }
}

fn validate_hash(hash: &str) -> Result<(), PackageError> {
    if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(PackageError::InvalidHash);
    }
    Ok(())
}

fn hash_file(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|error| error.to_string())?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).map_err(|error| error.to_string())?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex_digest(hasher.finalize()))
}

fn hex_digest(bytes: impl AsRef<[u8]>) -> String {
    bytes
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::environment_manager::RestartRequirement;
    use crate::process_execution::ProcessSpec;
    use std::path::PathBuf;

    fn identity() -> PackageIdentity {
        PackageIdentity::new("Aegis Test", "Aegis Labs", "1.2.3", "x64").unwrap()
    }

    fn plan(source: PathBuf, scope: InstallScope) -> PackagePlan {
        PackagePlan {
            identity: identity(),
            source: PackageSource::LocalFile(source),
            installer: ProcessSpec::new(std::env::current_exe().unwrap()),
            scope,
            expected_sha256: "00".repeat(32),
            signature: SignatureExpectation::new("Aegis Labs", "THUMBPRINT").unwrap(),
            dependencies: Vec::new(),
            environment: None,
            restart_requirement: RestartRequirement::None,
            rollback: RollbackPolicy::Required,
        }
    }

    #[test]
    fn rejects_ambiguous_package_identity() {
        assert!(matches!(
            PackageIdentity::new("", "Aegis Labs", "1.2.3", "x64"),
            Err(PackageError::AmbiguousIdentity)
        ));
    }

    #[test]
    fn rejects_unverifiable_source() {
        #[cfg(windows)]
        let source = PathBuf::from(r"C:\does-not-exist\aegis.msi");
        #[cfg(not(windows))]
        let source = PathBuf::from("/aegis-package-source-does-not-exist/aegis.msi");
        let result = plan(source, InstallScope::User).validate();
        assert!(matches!(result, Err(PackageError::SourceUnavailable)));
    }

    #[test]
    fn rejects_mismatched_publisher_version_and_architecture() {
        let source = std::env::current_exe().unwrap();
        let plan = plan(source, InstallScope::User);
        let evidence = PackageEvidence {
            identity: PackageIdentity::new("Aegis Test", "Other Publisher", "9.9.9", "arm64")
                .unwrap(),
            signature: SignatureEvidence::Trusted {
                publisher: "Other Publisher".into(),
                thumbprint: "THUMBPRINT".into(),
            },
            dependencies_satisfied: true,
        };
        assert!(matches!(
            plan.verify(&evidence),
            Err(PackageError::PublisherMismatch)
        ));
    }

    #[test]
    fn rejects_mismatched_package_name() {
        let plan = plan(std::env::current_exe().unwrap(), InstallScope::User);
        let evidence = PackageEvidence {
            identity: PackageIdentity::new("Other Package", "Aegis Labs", "1.2.3", "x64").unwrap(),
            signature: SignatureEvidence::Missing,
            dependencies_satisfied: true,
        };
        assert!(matches!(
            plan.verify(&evidence),
            Err(PackageError::NameMismatch)
        ));
    }

    #[test]
    fn rejects_shell_style_installer_executables() {
        let mut plan = plan(std::env::current_exe().unwrap(), InstallScope::User);
        plan.installer.executable = if cfg!(windows) {
            PathBuf::from(r"C:\Windows\System32\cmd.exe")
        } else {
            PathBuf::from("/bin/sh")
        };
        assert!(matches!(
            plan.validate(),
            Err(PackageError::ShellExecutionNotAllowed)
        ));
    }

    #[test]
    fn plan_digest_changes_when_scope_or_dependencies_change() {
        let mut plan = plan(std::env::current_exe().unwrap(), InstallScope::User);
        let original = plan.plan_digest();
        plan.scope = InstallScope::Machine;
        assert_ne!(original, plan.plan_digest());
        plan.scope = InstallScope::User;
        plan.dependencies.push(Dependency {
            name: "Dependency".into(),
            minimum_version: "1.0.0".into(),
        });
        assert_ne!(original, plan.plan_digest());
    }

    #[test]
    fn accepts_exact_identity_hash_signature_and_dependencies() {
        let source = std::env::current_exe().unwrap();
        let expected_sha256 = hash_file(&source).unwrap();
        let mut plan = plan(source, InstallScope::User);
        plan.expected_sha256 = expected_sha256.clone();
        plan.dependencies.push(Dependency {
            name: "Aegis Runtime".into(),
            minimum_version: "1.0.0".into(),
        });
        let evidence = PackageEvidence {
            identity: identity(),
            signature: SignatureEvidence::Trusted {
                publisher: "Aegis Labs".into(),
                thumbprint: "THUMBPRINT".into(),
            },
            dependencies_satisfied: true,
        };
        let result = plan.verify(&evidence).unwrap();
        assert!(result.identity_matches);
        assert!(result.hash_matches);
        assert!(result.signature_valid);
        assert_eq!(result.source_sha256, expected_sha256);
        assert_eq!(plan.plan_digest().len(), 64);
    }

    #[test]
    fn rejects_unsigned_payload() {
        let plan = plan(std::env::current_exe().unwrap(), InstallScope::User);
        let evidence = PackageEvidence {
            identity: identity(),
            signature: SignatureEvidence::Missing,
            dependencies_satisfied: true,
        };
        assert!(matches!(
            plan.verify(&evidence),
            Err(PackageError::UnsignedPayload)
        ));
    }

    #[test]
    fn rejects_missing_dependency() {
        let mut plan = plan(std::env::current_exe().unwrap(), InstallScope::User);
        plan.dependencies.push(Dependency {
            name: "Aegis Runtime".into(),
            minimum_version: "1.0.0".into(),
        });
        let evidence = PackageEvidence {
            identity: identity(),
            signature: SignatureEvidence::Trusted {
                publisher: "Aegis Labs".into(),
                thumbprint: "THUMBPRINT".into(),
            },
            dependencies_satisfied: false,
        };
        assert!(matches!(
            plan.verify(&evidence),
            Err(PackageError::MissingDependency)
        ));
    }

    #[test]
    fn machine_scope_requires_approval() {
        let result = plan(std::env::current_exe().unwrap(), InstallScope::Machine).validate();
        assert!(matches!(
            result,
            Err(PackageError::MachineScopeApprovalRequired)
        ));
    }
}
