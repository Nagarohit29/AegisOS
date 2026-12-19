//! Request dispatcher joining transport-authenticated identity, policy,
//! platform read-only capabilities, and the audit journal.
//!
//! This crate contains no service installation or auto-start logic.

pub mod agent_store;
pub mod approval_store;
pub mod environment_manager;
pub mod http_server;
pub mod local_control;
pub mod management;
pub mod mutation_session;
pub mod mutation_transaction;
pub mod package_management;
pub mod process_execution;
pub mod quarantine;
pub mod request_context;
pub mod session_agent;
pub mod session_context;
pub mod staging;

use crate::approval_store::PreviewReceipt;
use crate::mutation_session::{
    ApprovalSessionId, MutationSessionBinding, MutationSessionStore, SessionError,
};
use crate::mutation_transaction::{
    MutationIntent, MutationTransactionState, MutationTransactionStore,
};
use crate::quarantine::{QuarantineError, QuarantineStore};
use crate::request_context::AuthenticatedRequestContext;
use crate::session_context::SessionContext;
use crate::staging::{StageError, StageStore};
use aegis_core::{
    AgentId, AgentPolicy, AuditEvent, AuditJournal, AuditPhase, AuditSink, Capability,
    FilesystemMutationAction, FilesystemPreviewAction, MutationPathIdentity, MutationPlan,
    PolicyDecision, PolicyEngine, now_unix_ms,
};
use aegis_protocol::{AgentOperation, AgentRequest, AgentResponse, RequestValidationError};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformError {
    pub code: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MutationConfig {
    pub enabled: bool,
}

impl MutationConfig {
    pub const fn disabled() -> Self {
        Self { enabled: false }
    }
}

/// Shared by the normal control plane and the local approval CLI. Only the
/// explicitly constructed development coordinator has a mutation runtime.
pub const DEFAULT_MUTATION_CONFIG: MutationConfig = MutationConfig::disabled();

const DEFAULT_MUTATION_DEADLINE_MS: u128 = 30_000;

pub struct MutationRuntime {
    stage: StageStore,
    quarantine: QuarantineStore,
    transactions: MutationTransactionStore,
    active_mutation: AtomicBool,
    deadline_ms: u128,
}

impl MutationRuntime {
    pub fn new(root: impl Into<PathBuf>) -> std::io::Result<Self> {
        Self::with_deadline(root, DEFAULT_MUTATION_DEADLINE_MS)
    }

    fn with_deadline(root: impl Into<PathBuf>, deadline_ms: u128) -> std::io::Result<Self> {
        let root = root.into();
        let stage = StageStore::new(root.join("staging"), 256 * 1024 * 1024, 1024 * 1024 * 1024)?;
        let quarantine = QuarantineStore::new(
            root.join("quarantine"),
            1024 * 1024 * 1024,
            7 * 24 * 60 * 60 * 1_000,
        )
        .map_err(|error| std::io::Error::new(error.kind(), error.to_string()))?;
        let transactions = MutationTransactionStore::new(root.join("transactions"))?;

        let runtime = Self {
            stage,
            quarantine,
            transactions,
            active_mutation: AtomicBool::new(false),
            deadline_ms,
        };
        runtime.recover_on_startup()?;
        Ok(runtime)
    }

    /// Recover unfinished transaction and quarantine records before accepting
    /// another mutation. Recovery only marks ambiguous work for review; it
    /// never replays an OS operation automatically.
    pub fn recover_on_startup(&self) -> std::io::Result<()> {
        self.transactions.recover_on_startup()?;
        self.quarantine.recover_on_startup().map_err(|error| {
            std::io::Error::other(format!("quarantine recovery failed: {error:?}"))
        })?;
        Ok(())
    }

    fn deadline_exceeded(&self, started_at_unix_ms: u128) -> bool {
        now_unix_ms().saturating_sub(started_at_unix_ms) >= self.deadline_ms
    }

    fn try_acquire(&self) -> Option<MutationPermit<'_>> {
        // Dropping a permit releases the slot. Only construct one for its owner.
        self.active_mutation
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        Some(MutationPermit {
            active: &self.active_mutation,
        })
    }
}

struct MutationPermit<'a> {
    active: &'a AtomicBool,
}

impl Drop for MutationPermit<'_> {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
    }
}

struct MutationExecutionInput {
    action: FilesystemMutationAction,
    source: Option<String>,
    destination: Option<String>,
    session_id: Option<String>,
    staged_artifact_id: Option<String>,
}

pub trait ReadOnlyPlatform {
    fn system_info(&self) -> Result<Value, PlatformError>;
    fn process_list(&self) -> Result<Value, PlatformError>;
    fn file_metadata(
        &self,
        _path: &Path,
        _approved_roots: &[PathBuf],
    ) -> Result<Value, PlatformError> {
        Err(PlatformError {
            code: "file_metadata_unavailable",
        })
    }

    fn filesystem_preview(
        &self,
        _action: FilesystemPreviewAction,
        _source: Option<&Path>,
        _destination: Option<&Path>,
        _approved_roots: &[PathBuf],
    ) -> Result<Value, PlatformError> {
        Err(PlatformError {
            code: "filesystem_preview_unavailable",
        })
    }

    fn filesystem_mutation(&self, _plan: &MutationPlan) -> Result<Value, PlatformError> {
        Err(PlatformError {
            code: "mutation_platform_unavailable",
        })
    }
}

pub struct ControlPlane<P, A = AuditJournal> {
    policy: PolicyEngine,
    audit: A,
    platform: P,
    mutation_config: MutationConfig,
    mutation_sessions: Option<Arc<MutationSessionStore>>,
    mutation_runtime: Option<Arc<MutationRuntime>>,
}

impl<P: ReadOnlyPlatform, A: AuditSink> ControlPlane<P, A> {
    pub fn new(policy: PolicyEngine, audit: A, platform: P) -> Self {
        Self::with_mutation_config(policy, audit, platform, DEFAULT_MUTATION_CONFIG)
    }

    pub fn with_mutation_config(
        policy: PolicyEngine,
        audit: A,
        platform: P,
        mutation_config: MutationConfig,
    ) -> Self {
        Self {
            policy,
            audit,
            platform,
            mutation_config,
            mutation_sessions: None,
            mutation_runtime: None,
        }
    }

    pub fn with_mutation_sessions(
        policy: PolicyEngine,
        audit: A,
        platform: P,
        mutation_sessions: Arc<MutationSessionStore>,
    ) -> Self {
        let mut plane = Self::new(policy, audit, platform);
        plane.mutation_sessions = Some(mutation_sessions);
        plane
    }

    pub fn with_mutation_execution(
        policy: PolicyEngine,
        audit: A,
        platform: P,
        mutation_sessions: Arc<MutationSessionStore>,
        mutation_runtime: Arc<MutationRuntime>,
    ) -> Self {
        Self {
            policy,
            audit,
            platform,
            mutation_config: MutationConfig { enabled: true },
            mutation_sessions: Some(mutation_sessions),
            mutation_runtime: Some(mutation_runtime),
        }
    }

    /// Agent enrollment and revocation are local trusted-administrator actions.
    /// Never expose these methods through the agent request transport.
    pub fn register_agent(
        &mut self,
        agent_id: AgentId,
        policy: AgentPolicy,
    ) -> Result<(), &'static str> {
        self.policy.register_agent(agent_id, policy)
    }

    pub fn revoke_agent(&mut self, agent_id: &str) -> bool {
        self.policy.revoke_agent(agent_id)
    }

    /// Dispatch only after the transport has authenticated the agent and
    /// supplied its identity separately from the untrusted JSON request body.
    pub fn dispatch(
        &self,
        authenticated_agent_id: AgentId,
        request: AgentRequest,
    ) -> AgentResponse {
        self.dispatch_with_context(
            AuthenticatedRequestContext::agent(authenticated_agent_id),
            request,
        )
    }

    pub fn dispatch_with_context(
        &self,
        context: AuthenticatedRequestContext,
        request: AgentRequest,
    ) -> AgentResponse {
        let authenticated_agent_id = context.agent_id.clone();
        let request_id = bounded_request_id(&request.request_id);
        let capability = request.operation.capability();

        if let Err(validation_error) = request.validate() {
            let code = validation_code(validation_error);
            let event = audit_event(
                &request_id,
                &authenticated_agent_id,
                capability,
                AuditPhase::Authorization,
                PolicyDecision::Deny(code.into()),
                None,
            );
            if self.audit.append(&event).is_err() {
                return AgentResponse::failure(request_id, "audit_unavailable");
            }
            return AgentResponse::failure(request_id, code);
        }

        let operation = request.operation.clone();
        let is_preview = matches!(&operation, AgentOperation::FilesystemPreview { .. });
        let is_mutation = matches!(&operation, AgentOperation::FilesystemMutation { .. });
        let operation_for_hash = operation.clone();
        let core_request = match request.into_core_request(authenticated_agent_id.clone()) {
            Ok(request) => request,
            Err(error) => {
                return AgentResponse::failure(request_id, validation_code(error));
            }
        };

        let decision = self.policy.evaluate(&core_request);
        let authorization = audit_event(
            &request_id,
            &authenticated_agent_id,
            core_request.capability,
            AuditPhase::Authorization,
            decision.clone(),
            None,
        );

        // Fail closed: if we cannot persist the authorization decision, do not
        // invoke even a read-only platform capability.
        if self.audit.append(&authorization).is_err() {
            return AgentResponse::failure(request_id, "audit_unavailable");
        }

        if let PolicyDecision::Deny(reason) = decision {
            return AgentResponse::denied(request_id, reason);
        }

        if is_mutation && !self.mutation_config.enabled {
            let completion = audit_event(
                &request_id,
                &authenticated_agent_id,
                core_request.capability,
                AuditPhase::Execution,
                PolicyDecision::Allow,
                Some("mutation_disabled".into()),
            );
            if self.audit.append(&completion).is_err() {
                return AgentResponse::failure(request_id, "audit_completion_unavailable");
            }
            return AgentResponse::failure(request_id, "mutation_disabled");
        }

        let approved_roots = if matches!(
            core_request.capability,
            Capability::FileMetadataRead | Capability::FilePreviewRead | Capability::FileMutation
        ) {
            self.policy
                .filesystem_roots_for(&core_request.agent_id)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let execution = match operation {
            AgentOperation::SystemInfo => self.platform.system_info(),
            AgentOperation::ProcessList => self.platform.process_list(),
            AgentOperation::FileMetadata { path } => self
                .platform
                .file_metadata(Path::new(&path), &approved_roots),
            AgentOperation::FilesystemPreview {
                action,
                source,
                destination,
            } => self.platform.filesystem_preview(
                action,
                source.as_deref().map(Path::new),
                destination.as_deref().map(Path::new),
                &approved_roots,
            ),
            AgentOperation::FilesystemMutation {
                action,
                source,
                destination,
                session_id,
                staged_artifact_id,
            } => self.execute_mutation(
                &request_id,
                &authenticated_agent_id,
                MutationExecutionInput {
                    action,
                    source,
                    destination,
                    session_id,
                    staged_artifact_id,
                },
                &approved_roots,
            ),
        };

        let (outcome, response) = match execution {
            Ok(mut data) => {
                let outcome = if is_preview {
                    let outcome = preview_outcome(&data);
                    let plan_hash = preview_plan_hash(
                        &authenticated_agent_id,
                        &operation_for_hash,
                        &approved_roots,
                        &data,
                    );
                    if let Value::Object(object) = &mut data {
                        object.insert("plan_hash".into(), Value::String(plan_hash));
                    }
                    let receipt =
                        preview_receipt(&authenticated_agent_id, &operation_for_hash, &data);
                    if let Value::Object(object) = &mut data {
                        object.insert("approval_receipt".into(), receipt);
                    }
                    outcome
                } else {
                    "succeeded".into()
                };
                (outcome, AgentResponse::success(request_id.clone(), data))
            }
            Err(error) => (
                error.code.to_owned(),
                AgentResponse::failure(request_id.clone(), error.code),
            ),
        };

        let completion = audit_event(
            &request_id,
            &authenticated_agent_id,
            core_request.capability,
            AuditPhase::Execution,
            PolicyDecision::Allow,
            Some(outcome),
        );

        if self.audit.append(&completion).is_err() {
            // The operation is read-only today. Future mutating capabilities
            // must add transactional recovery before they can be enabled.
            return AgentResponse::failure(request_id, "audit_completion_unavailable");
        }

        response
    }

    pub fn dispatch_with_session(
        &self,
        session: SessionContext,
        request: AgentRequest,
    ) -> AgentResponse {
        self.dispatch_with_context(session.request_context().clone(), request)
    }

    fn execute_mutation(
        &self,
        request_id: &str,
        agent_id: &str,
        input: MutationExecutionInput,
        approved_roots: &[PathBuf],
    ) -> Result<Value, PlatformError> {
        let MutationExecutionInput {
            action,
            source,
            destination,
            session_id,
            staged_artifact_id,
        } = input;
        let sessions = self.mutation_sessions.as_ref().ok_or(PlatformError {
            code: "approval_session_invalid",
        })?;
        let runtime = self.mutation_runtime.as_ref().ok_or(PlatformError {
            code: "mutation_disabled",
        })?;
        let _permit = runtime.try_acquire().ok_or(PlatformError {
            code: "mutation_busy",
        })?;
        let started_at_unix_ms = now_unix_ms();
        let session_text = session_id.ok_or(PlatformError {
            code: "approval_session_invalid",
        })?;
        let session = ApprovalSessionId::from_string(&session_text).ok_or(PlatformError {
            code: "approval_session_invalid",
        })?;
        let binding = sessions
            .binding_for(&session, now_unix_ms())
            .map_err(session_platform_error)?;
        validate_mutation_binding(
            &binding,
            agent_id,
            action,
            source.as_deref(),
            destination.as_deref(),
            staged_artifact_id.as_deref(),
        )?;
        let expected_source = if matches!(
            action,
            FilesystemMutationAction::Replace
                | FilesystemMutationAction::Move
                | FilesystemMutationAction::Delete
        ) {
            decode_bound_identity(binding.approval_binding.source_identity.as_deref())?
        } else {
            None
        };
        let expected_destination = if action == FilesystemMutationAction::Replace {
            Some(approved_replacement_destination(
                binding.approval_binding.destination_identity.as_deref(),
            )?)
        } else {
            None
        };

        let replacement = if action == FilesystemMutationAction::Replace {
            let binding = approved_replacement_binding(&binding.approval_binding)?;
            if !cfg!(all(windows, feature = "experimental-txf")) {
                return Err(PlatformError {
                    code: "mutation_disabled",
                });
            }
            Some(binding)
        } else {
            None
        };

        let transaction_id = mutation_transaction_id(request_id);
        let source_identity = binding.approval_binding.source_identity.clone();
        let destination_identity = binding.approval_binding.destination_identity.clone();
        let intent = MutationIntent {
            transaction_id: transaction_id.clone(),
            approval_id: binding.approval_id.clone(),
            agent_id: agent_id.to_owned(),
            user_sid: binding.gateway_sid.clone(),
            plan_hash: binding.approval_binding.plan_hash.clone(),
            action,
            source_identity_digest: source_identity,
            destination_identity_digest: destination_identity,
            created_at_unix_ms: now_unix_ms(),
        };
        let transaction = runtime
            .transactions
            .begin_intent(intent)
            .map_err(|_| PlatformError {
                code: "mutation_transaction_unavailable",
            })?;
        runtime
            .transactions
            .commit_intent(&transaction, &self.audit)
            .map_err(|_| PlatformError {
                code: "mutation_audit_unavailable",
            })?;
        if runtime.deadline_exceeded(started_at_unix_ms) {
            let _ = runtime.transactions.transition(
                &transaction,
                MutationTransactionState::RecoveryNeeded,
                Some("mutation_deadline_exceeded"),
            );
            return Err(PlatformError {
                code: "mutation_deadline_exceeded",
            });
        }

        let source_path = source.as_deref().map(PathBuf::from);
        let destination_path = destination.as_deref().map(PathBuf::from);
        let approved_root = select_approved_root(
            approved_roots,
            source_path.as_deref().or(destination_path.as_deref()),
        )
        .ok_or(PlatformError {
            code: "target_outside_approved_root",
        })?;

        let staged_path = match action {
            FilesystemMutationAction::Create | FilesystemMutationAction::Replace => {
                let artifact_id = staged_artifact_id.as_deref().ok_or(PlatformError {
                    code: "approval_binding_mismatch",
                })?;
                Some(
                    runtime
                        .stage
                        .payload_path_for_runtime(
                            artifact_id,
                            &binding.gateway_sid,
                            &binding.approval_id,
                        )
                        .map_err(stage_platform_error)?,
                )
            }
            FilesystemMutationAction::Move | FilesystemMutationAction::Delete => None,
        };

        let quarantine_path = if action == FilesystemMutationAction::Delete {
            let source_path = source_path.as_deref().ok_or(PlatformError {
                code: "source_required",
            })?;
            runtime
                .quarantine
                .prepare(
                    source_path,
                    &transaction_id,
                    &binding.approval_id,
                    &binding.gateway_sid,
                )
                .map_err(quarantine_platform_error)?;
            Some(
                runtime
                    .quarantine
                    .payload_path_for_runtime(&transaction_id, &binding.gateway_sid)
                    .map_err(quarantine_platform_error)?,
            )
        } else {
            None
        };

        if runtime.deadline_exceeded(started_at_unix_ms) {
            let _ = runtime.transactions.transition(
                &transaction,
                MutationTransactionState::RecoveryNeeded,
                Some("mutation_deadline_exceeded"),
            );
            return Err(PlatformError {
                code: "mutation_deadline_exceeded",
            });
        }

        runtime
            .transactions
            .transition(&transaction, MutationTransactionState::Prepared, None)
            .map_err(|_| PlatformError {
                code: "mutation_recovery_needed",
            })?;

        let plan = MutationPlan {
            action,
            approved_root,
            source_path,
            destination_path,
            expected_source,
            expected_destination,
            staged_artifact_path: staged_path,
            quarantine_path,
            replacement,
        };

        sessions
            .consume(&session, &binding, now_unix_ms())
            .map_err(session_platform_error)?;
        runtime
            .transactions
            .transition(&transaction, MutationTransactionState::Committing, None)
            .map_err(|_| PlatformError {
                code: "mutation_recovery_needed",
            })?;

        let platform_data = match self.platform.filesystem_mutation(&plan) {
            Ok(data) => data,
            Err(error) => {
                let _ = runtime.transactions.transition(
                    &transaction,
                    MutationTransactionState::RecoveryNeeded,
                    Some(error.code),
                );
                return Err(error);
            }
        };

        if runtime.deadline_exceeded(started_at_unix_ms) {
            let _ = runtime.transactions.transition(
                &transaction,
                MutationTransactionState::RecoveryNeeded,
                Some("mutation_deadline_exceeded"),
            );
            return Err(PlatformError {
                code: "mutation_deadline_exceeded",
            });
        }

        if action == FilesystemMutationAction::Delete {
            runtime
                .quarantine
                .complete_for_runtime(&transaction_id, &binding.gateway_sid)
                .map_err(|_| {
                    let _ = runtime.transactions.transition(
                        &transaction,
                        MutationTransactionState::RecoveryNeeded,
                        Some("quarantine_record_unavailable"),
                    );
                    PlatformError {
                        code: "mutation_recovery_needed",
                    }
                })?;
        } else if let Some(artifact_id) = staged_artifact_id.as_deref() {
            runtime
                .stage
                .complete_for_runtime(artifact_id, &binding.gateway_sid, &binding.approval_id)
                .map_err(|_| {
                    let _ = runtime.transactions.transition(
                        &transaction,
                        MutationTransactionState::RecoveryNeeded,
                        Some("staging_cleanup_failed"),
                    );
                    PlatformError {
                        code: "mutation_recovery_needed",
                    }
                })?;
        }

        runtime
            .transactions
            .commit_completion(&transaction, &self.audit)
            .map_err(|_| PlatformError {
                code: "mutation_recovery_needed",
            })?;

        Ok(serde_json::json!({
            "transaction_id": transaction_id,
            "outcome": "mutation_succeeded",
            "platform": platform_data,
        }))
    }
}

fn validate_mutation_binding(
    binding: &MutationSessionBinding,
    agent_id: &str,
    action: FilesystemMutationAction,
    source: Option<&str>,
    destination: Option<&str>,
    staged_artifact_id: Option<&str>,
) -> Result<(), PlatformError> {
    let approval = &binding.approval_binding;
    if approval.agent_id != agent_id
        || approval.user_sid != binding.gateway_sid
        || approval.protected_os
        || approval.approval_level == "protected_os"
        || approval.scope != crate::approval_store::ApprovalScope::ApprovedRoots
    {
        return Err(PlatformError {
            code: "approval_session_invalid",
        });
    }
    if approval.action != mutation_action_name(action)
        || approval.source_path.as_deref() != source
        || approval.destination_path.as_deref() != destination
    {
        return Err(PlatformError {
            code: "approval_binding_mismatch",
        });
    }
    match action {
        FilesystemMutationAction::Create | FilesystemMutationAction::Replace => {
            if approval.staged_artifact_id.as_deref() != staged_artifact_id {
                return Err(PlatformError {
                    code: "approval_binding_mismatch",
                });
            }
        }
        FilesystemMutationAction::Move | FilesystemMutationAction::Delete => {
            if staged_artifact_id.is_some() || approval.staged_artifact_id.is_some() {
                return Err(PlatformError {
                    code: "approval_binding_mismatch",
                });
            }
        }
    }
    Ok(())
}

/// Bind a metadata-only preview to the original bytes and permissions at the
/// trusted local approval boundary, before the approval is displayed or issued.
/// The gateway never calls this and never receives the content fingerprint.
#[cfg(all(windows, feature = "experimental-txf"))]
pub fn bind_local_replacement(
    root: &Path,
    staged: &staging::StagedArtifact,
    approval: &mut approval_store::ApprovalBinding,
) -> Result<(), PlatformError> {
    let invalid = PlatformError {
        code: "approval_binding_mismatch",
    };
    if approval.action != "replace"
        || approval.protected_os
        || approval.conflict.is_some()
        || approval.scope != approval_store::ApprovalScope::ApprovedRoots
    {
        return Err(invalid);
    }
    let text = approval
        .destination_identity
        .as_deref()
        .ok_or_else(|| invalid.clone())?;
    let expected = approved_replacement_destination(Some(text))?;
    let mut identity: Value = serde_json::from_str(text).map_err(|_| invalid.clone())?;
    if identity.get("version").is_some()
        || identity.get("staged_index").is_some()
        || staged.owner_sid != approval.user_sid
        || staged.destination_volume_serial != expected.volume_serial
        || approval.staged_artifact_id.as_deref() != Some(staged.artifact_id.as_str())
        || approval.staged_artifact_hash.as_deref() != Some(staged.content_hash.as_str())
        || approval.staged_artifact_len != Some(staged.byte_length)
    {
        return Err(invalid);
    }
    identity["staged_index"] =
        Value::from(staged.payload_file_index.ok_or_else(|| invalid.clone())?);
    let path = approval.destination_path.as_deref().ok_or(invalid)?;
    let version = aegis_windows::WindowsMutationAdapter::new()
        .replacement_version(root, Path::new(path), &expected)
        .map_err(|_| PlatformError {
            code: "mutation_conflict",
        })?;
    identity["version"] = Value::String(approval_store::encode_hex(&version));
    approval.destination_identity = Some(identity.to_string());
    Ok(())
}

fn approved_replacement_binding(
    approval: &approval_store::ApprovalBinding,
) -> Result<aegis_core::ReplacementBinding, PlatformError> {
    let invalid = || PlatformError {
        code: "approval_binding_mismatch",
    };
    let identity: Value = serde_json::from_str(
        approval
            .destination_identity
            .as_deref()
            .ok_or_else(invalid)?,
    )
    .map_err(|_| invalid())?;
    let digest = |text: Option<&str>| {
        text.and_then(approval_store::decode_hex_32)
            .ok_or_else(invalid)
    };
    Ok(aegis_core::ReplacementBinding {
        destination_version: digest(identity.get("version").and_then(Value::as_str))?,
        staged_file_index: identity
            .get("staged_index")
            .and_then(Value::as_u64)
            .ok_or_else(invalid)?,
        staged_sha256: digest(approval.staged_artifact_hash.as_deref())?,
        staged_len: approval.staged_artifact_len.ok_or_else(invalid)?,
    })
}

fn approved_replacement_destination(
    value: Option<&str>,
) -> Result<MutationPathIdentity, PlatformError> {
    decode_bound_identity(value)?.ok_or(PlatformError {
        code: "approval_binding_mismatch",
    })
}

fn decode_bound_identity(
    value: Option<&str>,
) -> Result<Option<MutationPathIdentity>, PlatformError> {
    let Some(value) = value else {
        return Ok(None);
    };
    let parsed: Value = serde_json::from_str(value).map_err(|_| PlatformError {
        code: "approval_binding_mismatch",
    })?;
    if !parsed
        .get("exists")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Ok(None);
    }
    Ok(Some(MutationPathIdentity {
        volume_serial: parsed
            .get("volume_serial")
            .and_then(Value::as_u64)
            .and_then(|serial| u32::try_from(serial).ok())
            .ok_or(PlatformError {
                code: "approval_binding_mismatch",
            })?,
        file_index: parsed
            .get("file_index")
            .and_then(Value::as_u64)
            .ok_or(PlatformError {
                code: "approval_binding_mismatch",
            })?,
        byte_length: parsed
            .get("size_bytes")
            .and_then(Value::as_u64)
            .ok_or(PlatformError {
                code: "approval_binding_mismatch",
            })?,
        is_directory: parsed
            .get("is_directory")
            .and_then(Value::as_bool)
            .ok_or(PlatformError {
                code: "approval_binding_mismatch",
            })?,
        is_reparse: false,
        readonly: parsed
            .get("readonly")
            .and_then(Value::as_bool)
            .ok_or(PlatformError {
                code: "approval_binding_mismatch",
            })?,
    }))
}

fn select_approved_root(roots: &[PathBuf], target: Option<&Path>) -> Option<PathBuf> {
    let target = target?;
    let target_text = target.to_string_lossy().to_ascii_lowercase();
    roots
        .iter()
        .find(|root| {
            let root_text = root.to_string_lossy().to_ascii_lowercase();
            target_text == root_text
                || (target_text.starts_with(&root_text)
                    && target_text
                        .as_bytes()
                        .get(root_text.len())
                        .is_some_and(|separator| *separator == b'\\'))
        })
        .cloned()
        .or_else(|| roots.first().cloned())
}

fn mutation_action_name(action: FilesystemMutationAction) -> &'static str {
    match action {
        FilesystemMutationAction::Create => "create",
        FilesystemMutationAction::Replace => "replace",
        FilesystemMutationAction::Move => "move",
        FilesystemMutationAction::Delete => "delete",
    }
}

fn mutation_transaction_id(request_id: &str) -> String {
    let suffix = {
        let value = bounded_code(request_id);
        if value.is_empty() {
            "request".to_owned()
        } else {
            value
        }
    };
    format!("tx-{}-{}-{}", now_unix_ms(), std::process::id(), suffix)
}

fn session_platform_error(error: SessionError) -> PlatformError {
    PlatformError { code: error.code() }
}

fn stage_platform_error(error: StageError) -> PlatformError {
    let code = match error {
        StageError::OwnerMismatch
        | StageError::SessionMismatch
        | StageError::Expired
        | StageError::NotFound => "approval_session_invalid",
        StageError::ArtifactChanged => "mutation_conflict",
        StageError::QuotaExceeded | StageError::ArtifactTooLarge => "mutation_staging_limit",
        _ => "mutation_staging_unavailable",
    };
    PlatformError { code }
}

fn quarantine_platform_error(error: QuarantineError) -> PlatformError {
    let code = match error {
        QuarantineError::OwnerMismatch | QuarantineError::Expired | QuarantineError::NotFound => {
            "approval_session_invalid"
        }
        QuarantineError::SourceChanged
        | QuarantineError::PayloadChanged
        | QuarantineError::DestinationConflict => "mutation_conflict",
        _ => "mutation_quarantine_unavailable",
    };
    PlatformError { code }
}

fn audit_event(
    request_id: &str,
    agent_id: &str,
    capability: Capability,
    phase: AuditPhase,
    decision: PolicyDecision,
    outcome: Option<String>,
) -> AuditEvent {
    AuditEvent {
        timestamp_unix_ms: now_unix_ms(),
        request_id: request_id.to_owned(),
        agent_id: bounded_request_id(agent_id),
        capability,
        phase,
        decision,
        outcome,
    }
}

fn preview_outcome(data: &Value) -> String {
    match data.get("conflict").and_then(Value::as_str) {
        Some(conflict) => format!("preview_conflict_{}", bounded_code(conflict)),
        None => "preview_eligible".into(),
    }
}

fn bounded_code(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric() || *character == '_')
        .take(64)
        .collect()
}

fn preview_plan_hash(
    agent_id: &str,
    operation: &AgentOperation,
    approved_roots: &[PathBuf],
    result: &Value,
) -> String {
    let material = serde_json::json!({
        "agent_id": agent_id,
        "operation": operation,
        "approved_roots": approved_roots,
        "result": result,
    });
    let digest = Sha256::digest(serde_json::to_vec(&material).unwrap_or_default());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn preview_receipt(agent_id: &str, operation: &AgentOperation, data: &Value) -> Value {
    let AgentOperation::FilesystemPreview {
        action,
        source,
        destination,
    } = operation
    else {
        return Value::Null;
    };
    let receipt = PreviewReceipt {
        agent_id: agent_id.to_owned(),
        plan_hash: data
            .get("plan_hash")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        action: preview_action_name(*action).to_owned(),
        source_path: source.clone(),
        destination_path: destination.clone(),
        source_identity: preview_path_identity(data.get("source")),
        destination_identity: preview_path_identity(data.get("destination")),
        eligible: data
            .get("eligible")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        approval_required: data
            .get("approval_required")
            .and_then(Value::as_str)
            .unwrap_or("user")
            .to_owned(),
        protected_os: data
            .get("protected_os")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        conflict: data
            .get("conflict")
            .and_then(Value::as_str)
            .map(str::to_owned),
    };
    serde_json::to_value(receipt).unwrap_or(Value::Null)
}

fn preview_action_name(action: FilesystemPreviewAction) -> &'static str {
    match action {
        FilesystemPreviewAction::Create => "create",
        FilesystemPreviewAction::Replace => "replace",
        FilesystemPreviewAction::Move => "move",
        FilesystemPreviewAction::Delete => "delete",
    }
}

fn preview_path_identity(value: Option<&Value>) -> Option<String> {
    let value = value.filter(|value| !value.is_null())?;
    serde_json::to_string(value).ok()
}

fn bounded_request_id(value: &str) -> String {
    if value.is_empty() {
        return "<missing>".into();
    }
    let mut end = value.len().min(aegis_protocol::MAX_REQUEST_ID_BYTES);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

fn validation_code(error: RequestValidationError) -> &'static str {
    match error {
        RequestValidationError::UnsupportedVersion => "unsupported_api_version",
        RequestValidationError::UnsupportedCapabilityContractVersion => {
            "unsupported_capability_contract_version"
        }
        RequestValidationError::MissingRequestId => "request_id_required",
        RequestValidationError::RequestIdTooLong => "request_id_too_long",
        RequestValidationError::EmptyTarget => "target_required",
        RequestValidationError::TargetTooLong => "target_too_long",
        RequestValidationError::TargetMustBeAbsolute => "target_must_be_absolute",
        RequestValidationError::PreviewSourceRequired => "preview_source_required",
        RequestValidationError::PreviewSourceUnexpected => "preview_source_unexpected",
        RequestValidationError::PreviewDestinationRequired => "preview_destination_required",
        RequestValidationError::PreviewDestinationUnexpected => "preview_destination_unexpected",
        RequestValidationError::MutationSessionRequired => "mutation_session_required",
        RequestValidationError::MutationSessionTooLong => "mutation_session_too_long",
        RequestValidationError::MutationArtifactRequired => "mutation_artifact_required",
        RequestValidationError::MutationArtifactUnexpected => "mutation_artifact_unexpected",
        RequestValidationError::MutationArtifactTooLong => "mutation_artifact_too_long",
    }
}

#[cfg(windows)]
pub struct NativeWindowsPlatform;

#[cfg(windows)]
impl ReadOnlyPlatform for NativeWindowsPlatform {
    fn system_info(&self) -> Result<Value, PlatformError> {
        let snapshot = aegis_windows::system_snapshot().map_err(|_| PlatformError {
            code: "system_info_unavailable",
        })?;
        serde_json::to_value(snapshot).map_err(|_| PlatformError {
            code: "serialization_failed",
        })
    }

    fn process_list(&self) -> Result<Value, PlatformError> {
        let snapshot = aegis_windows::process_snapshot().map_err(|_| PlatformError {
            code: "process_list_unavailable",
        })?;
        serde_json::to_value(snapshot).map_err(|_| PlatformError {
            code: "serialization_failed",
        })
    }

    fn file_metadata(
        &self,
        path: &Path,
        approved_roots: &[PathBuf],
    ) -> Result<Value, PlatformError> {
        let snapshot = aegis_windows::file_metadata(path, approved_roots).map_err(|error| {
            let code = match error.operation {
                "target_outside_approved_root" => "target_outside_approved_root",
                "no_approved_roots" => "no_filesystem_roots_granted",
                _ => "file_metadata_unavailable",
            };
            PlatformError { code }
        })?;
        serde_json::to_value(snapshot).map_err(|_| PlatformError {
            code: "serialization_failed",
        })
    }

    fn filesystem_preview(
        &self,
        action: FilesystemPreviewAction,
        source: Option<&Path>,
        destination: Option<&Path>,
        approved_roots: &[PathBuf],
    ) -> Result<Value, PlatformError> {
        let action_name = match action {
            FilesystemPreviewAction::Create => "create",
            FilesystemPreviewAction::Replace => "replace",
            FilesystemPreviewAction::Move => "move",
            FilesystemPreviewAction::Delete => "delete",
        };
        let snapshot =
            aegis_windows::filesystem_preview(action_name, source, destination, approved_roots)
                .map_err(|error| {
                    let code = match error.operation {
                        "no_approved_roots" => "no_filesystem_roots_granted",
                        "remote_or_device_path_not_allowed" => "remote_path_not_allowed",
                        _ => "filesystem_preview_unavailable",
                    };
                    PlatformError { code }
                })?;
        serde_json::to_value(snapshot).map_err(|_| PlatformError {
            code: "serialization_failed",
        })
    }

    fn filesystem_mutation(&self, plan: &MutationPlan) -> Result<Value, PlatformError> {
        let adapter = aegis_windows::WindowsMutationAdapter::new();
        adapter.apply(plan).map_err(|error| {
            let code = match error.code {
                "approved_root_violation" => "target_outside_approved_root",
                "protected_path" => "protected_os_mutation_disabled",
                "destination_conflict" | "destination_missing" | "identity_changed" => {
                    "mutation_conflict"
                }
                "cross_volume" => "mutation_cross_volume",
                "readonly_denied" => "mutation_access_denied",
                other => other,
            };
            PlatformError { code }
        })?;
        Ok(serde_json::json!({ "committed": true }))
    }
}

#[cfg(not(windows))]
pub struct NativeWindowsPlatform;

#[cfg(not(windows))]
impl ReadOnlyPlatform for NativeWindowsPlatform {
    fn system_info(&self) -> Result<Value, PlatformError> {
        Err(PlatformError {
            code: "unsupported_platform",
        })
    }

    fn process_list(&self) -> Result<Value, PlatformError> {
        Err(PlatformError {
            code: "unsupported_platform",
        })
    }
}

#[cfg(test)]
#[path = "../tests/support/dispatch.rs"]
mod dispatch_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct MockPlatform {
        calls: Arc<AtomicUsize>,
        fail_mutation: bool,
    }

    impl ReadOnlyPlatform for MockPlatform {
        fn system_info(&self) -> Result<Value, PlatformError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(serde_json::json!({ "os_family": "test", "cpu_count": 4 }))
        }

        fn process_list(&self) -> Result<Value, PlatformError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(serde_json::json!({ "processes": [], "truncated": false }))
        }

        fn file_metadata(
            &self,
            _path: &Path,
            _approved_roots: &[PathBuf],
        ) -> Result<Value, PlatformError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(serde_json::json!({ "size_bytes": 12 }))
        }

        fn filesystem_preview(
            &self,
            _action: FilesystemPreviewAction,
            _source: Option<&Path>,
            _destination: Option<&Path>,
            _approved_roots: &[PathBuf],
        ) -> Result<Value, PlatformError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(serde_json::json!({
                "eligible": true,
                "approval_required": "user",
                "conflict": null
            }))
        }

        fn filesystem_mutation(&self, plan: &MutationPlan) -> Result<Value, PlatformError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.fail_mutation {
                return Err(PlatformError {
                    code: "mutation_test_platform_failed",
                });
            }
            if plan.action == FilesystemMutationAction::Delete {
                fs::rename(
                    plan.source_path.as_ref().unwrap(),
                    plan.quarantine_path.as_ref().unwrap(),
                )
                .map_err(|_| PlatformError {
                    code: "mutation_test_platform_failed",
                })?;
            }
            Ok(serde_json::json!({ "committed": true }))
        }
    }

    pub(super) fn temp_dir(label: &str) -> PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        // Windows can return the same timestamp to parallel fixtures in this process.
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "aegisos-runtime-{label}-{}-{nonce}-{id}",
            std::process::id()
        ))
    }

    #[test]
    #[ignore = "manual release benchmark; run with --release --ignored --nocapture"]
    fn mutation_dispatch_latency_benchmark() {
        use std::time::Instant;

        let dir = temp_dir("mutation-dispatch-benchmark");
        fs::create_dir_all(&dir).unwrap();
        let approval_dir = dir.join("approvals");
        let sid = crate::local_control::current_process_sid()
            .unwrap_or_else(|_| "S-1-5-21-1-2-3-4".to_owned());
        let sessions = Arc::new(MutationSessionStore::new(&approval_dir, &sid).unwrap());
        let runtime = Arc::new(MutationRuntime::new(dir.join("runtime")).unwrap());
        let calls = Arc::new(AtomicUsize::new(0));
        let mut policy = PolicyEngine::new();
        policy
            .register_agent(
                "agent-1".into(),
                AgentPolicy {
                    enabled: true,
                    capabilities: [Capability::FileMutation].into_iter().collect(),
                    filesystem_roots: vec![dir.clone()],
                },
            )
            .unwrap();
        let plane = ControlPlane::with_mutation_execution(
            policy,
            AuditJournal::new(dir.join("audit.jsonl")),
            MockPlatform {
                calls: calls.clone(),
                fail_mutation: false,
            },
            sessions.clone(),
            runtime,
        );

        let staged_source = dir.join("staging-source.txt");
        let staged_destination = dir.join("staging-destination.txt");
        fs::write(&staged_source, b"benchmark staged payload").unwrap();
        let stage_store = StageStore::new(
            dir.join("staging-metrics"),
            256 * 1024 * 1024,
            1024 * 1024 * 1024,
        )
        .unwrap();
        let staged_artifact = stage_store
            .stage_from_path(
                &staged_source,
                &staged_destination,
                &sid,
                "benchmark-session",
            )
            .unwrap();
        let bytes_staged = staged_artifact.byte_length;
        stage_store
            .cancel(&staged_artifact.artifact_id, &sid, "benchmark-session")
            .unwrap();

        let mut latencies_us = Vec::with_capacity(32);
        let mut failures = 0_u64;
        for index in 0..32_u64 {
            let source = dir.join(format!("benchmark-{index}.txt"));
            fs::write(&source, b"source").unwrap();
            let binding = crate::approval_store::ApprovalBinding {
                agent_id: "agent-1".to_owned(),
                user_sid: sid.clone(),
                plan_hash: format!("{index:064x}"),
                action: "delete".to_owned(),
                source_path: Some(source.display().to_string()),
                destination_path: None,
                source_identity: Some(
                    serde_json::json!({
                        "exists": true,
                        "is_directory": false,
                        "size_bytes": 6,
                        "readonly": false,
                        "volume_serial": 1,
                        "file_index": index + 1
                    })
                    .to_string(),
                ),
                destination_identity: None,
                staged_artifact_id: None,
                staged_artifact_hash: None,
                staged_artifact_len: None,
                conflict: None,
                approval_level: "user".to_owned(),
                scope: crate::approval_store::ApprovalScope::ApprovedRoots,
                protected_os: false,
            };
            let now = now_unix_ms();
            let issued = {
                let mut approvals =
                    crate::approval_store::ApprovalStore::load(&approval_dir).unwrap();
                approvals
                    .issue_persisted(binding.clone(), now, 60_000)
                    .unwrap()
            };
            let session = sessions
                .activate(&issued.id, &issued.secret, &binding, now + 1)
                .unwrap();
            let request = AgentRequest {
                api_version: aegis_protocol::API_VERSION,
                contract_version: aegis_protocol::CAPABILITY_CONTRACT_VERSION,
                request_id: format!("benchmark-{index}"),
                operation: AgentOperation::FilesystemMutation {
                    action: aegis_protocol::FilesystemMutationAction::Delete,
                    source: Some(source.display().to_string()),
                    destination: None,
                    session_id: Some(session.id.as_str().to_owned()),
                    staged_artifact_id: None,
                },
            };
            let started = Instant::now();
            let response = plane.dispatch("agent-1".into(), request);
            latencies_us.push(started.elapsed().as_secs_f64() * 1_000_000.0);
            if response.status != aegis_protocol::ResponseStatus::Ok {
                failures += 1;
            }
        }

        latencies_us.sort_by(f64::total_cmp);
        let percentile = |fraction: f64| {
            let index = ((latencies_us.len() - 1) as f64 * fraction).round() as usize;
            latencies_us[index]
        };
        let quarantine_root = dir.join(".aegisos-quarantine");
        let quarantine_bytes = fs::read_dir(&quarantine_root)
            .unwrap()
            .map(|entry| entry.unwrap().metadata().unwrap().len())
            .sum::<u64>();
        let recovery_count = fs::read_dir(dir.join("runtime").join("transactions"))
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| fs::read_to_string(entry.path()).ok())
            .filter(|contents| contents.contains(r#""state":"recovery_needed""#))
            .count();

        println!(
            "mutation_dispatch_p50_us={:.3} mutation_dispatch_p95_us={:.3} mutation_dispatch_p99_us={:.3} bytes_staged={} quarantine_bytes={} recovery_count={} failure_count={}",
            percentile(0.50),
            percentile(0.95),
            percentile(0.99),
            bytes_staged,
            quarantine_bytes,
            recovery_count,
            failures
        );
        assert_eq!(failures, 0);
        assert_eq!(recovery_count, 0);
        assert_eq!(calls.load(Ordering::SeqCst), 32);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    #[ignore = "manual release benchmark; run with --release --ignored --nocapture"]
    fn mutation_permit_latency_benchmark() {
        use std::time::Instant;

        let dir = temp_dir("mutation-permit-benchmark");
        let runtime = MutationRuntime::new(dir.join("runtime")).unwrap();
        let mut samples_us = Vec::with_capacity(1_000);
        for _ in 0..1_000 {
            let started = Instant::now();
            let permit = runtime.try_acquire().unwrap();
            samples_us.push(started.elapsed().as_secs_f64() * 1_000_000.0);
            drop(permit);
        }
        samples_us.sort_by(f64::total_cmp);
        let percentile = |fraction: f64| {
            let index = ((samples_us.len() - 1) as f64 * fraction).round() as usize;
            samples_us[index]
        };
        println!(
            "mutation_permit_p50_us={:.3} mutation_permit_p95_us={:.3} mutation_permit_p99_us={:.3}",
            percentile(0.50),
            percentile(0.95),
            percentile(0.99)
        );
        fs::remove_dir_all(dir).unwrap();
    }

    fn make_plane(
        audit_path: PathBuf,
        capabilities: &[Capability],
        calls: Arc<AtomicUsize>,
    ) -> ControlPlane<MockPlatform> {
        let mut policy = PolicyEngine::new();
        policy
            .register_agent(
                "agent-1".into(),
                AgentPolicy {
                    enabled: true,
                    capabilities: capabilities.iter().copied().collect::<BTreeSet<_>>(),
                    filesystem_roots: vec![],
                },
            )
            .unwrap();
        ControlPlane::new(
            policy,
            AuditJournal::new(audit_path),
            MockPlatform {
                calls,
                fail_mutation: false,
            },
        )
    }

    pub(super) fn request(operation: AgentOperation) -> AgentRequest {
        AgentRequest {
            api_version: aegis_protocol::API_VERSION,
            contract_version: aegis_protocol::CAPABILITY_CONTRACT_VERSION,
            request_id: "request-1".into(),
            operation,
        }
    }

    #[test]
    fn authenticated_request_context_dispatches_without_using_request_body_identity() {
        let dir = temp_dir("authenticated-context");
        let calls = Arc::new(AtomicUsize::new(0));
        let plane = make_plane(
            dir.join("audit.jsonl"),
            &[Capability::SystemInfoRead],
            calls.clone(),
        );
        let context =
            AuthenticatedRequestContext::new("agent-1", Some("S-1-5-21-100"), Some(1)).unwrap();

        let response = plane.dispatch_with_context(context, request(AgentOperation::SystemInfo));

        assert_eq!(response.status, aegis_protocol::ResponseStatus::Ok);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn authorized_system_info_is_dispatched_and_audited() {
        let dir = temp_dir("success");
        let audit = dir.join("audit.jsonl");
        let calls = Arc::new(AtomicUsize::new(0));
        let plane = make_plane(audit.clone(), &[Capability::SystemInfoRead], calls.clone());

        let response = plane.dispatch("agent-1".into(), request(AgentOperation::SystemInfo));

        assert_eq!(response.status, aegis_protocol::ResponseStatus::Ok);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let lines = fs::read_to_string(&audit).unwrap();
        let records = lines
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0]["event"]["phase"], "authorization");
        assert_eq!(records[1]["event"]["phase"], "execution");
        assert_eq!(records[1]["event"]["outcome"], "succeeded");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn ungranted_capability_is_denied_without_platform_call() {
        let dir = temp_dir("denied");
        let audit = dir.join("audit.jsonl");
        let calls = Arc::new(AtomicUsize::new(0));
        let plane = make_plane(audit.clone(), &[Capability::SystemInfoRead], calls.clone());

        let response = plane.dispatch("agent-1".into(), request(AgentOperation::ProcessList));

        assert_eq!(response.status, aegis_protocol::ResponseStatus::Denied);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let records = fs::read_to_string(&audit).unwrap();
        assert_eq!(records.lines().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn audit_failure_fails_closed_before_platform_call() {
        let dir = temp_dir("audit-fail");
        fs::create_dir_all(&dir).unwrap();
        let blocker = dir.join("not-a-directory");
        fs::write(&blocker, "block").unwrap();
        let audit = blocker.join("audit.jsonl");
        let calls = Arc::new(AtomicUsize::new(0));
        let plane = make_plane(audit, &[Capability::SystemInfoRead], calls.clone());

        let response = plane.dispatch("agent-1".into(), request(AgentOperation::SystemInfo));

        assert_eq!(response.status, aegis_protocol::ResponseStatus::Error);
        assert_eq!(response.error.unwrap().code, "audit_unavailable");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn authorized_filesystem_preview_is_executed_with_scoped_roots() {
        let dir = temp_dir("preview-dispatch");
        fs::create_dir_all(&dir).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let destination = dir.join("new.txt");
        let mut policy = PolicyEngine::new();
        policy
            .register_agent(
                "agent-1".into(),
                AgentPolicy {
                    enabled: true,
                    capabilities: [Capability::FilePreviewRead].into_iter().collect(),
                    filesystem_roots: vec![dir.clone()],
                },
            )
            .unwrap();
        let plane = ControlPlane::new(
            policy,
            AuditJournal::new(dir.join("audit.jsonl")),
            MockPlatform {
                calls: calls.clone(),
                fail_mutation: false,
            },
        );
        let response = plane.dispatch(
            "agent-1".into(),
            request(AgentOperation::FilesystemPreview {
                action: aegis_protocol::PreviewAction::Create,
                source: None,
                destination: Some(destination.display().to_string()),
            }),
        );
        assert_eq!(response.status, aegis_protocol::ResponseStatus::Ok);
        let data = response.data.unwrap();
        assert_eq!(data["eligible"], true);
        assert_eq!(data["plan_hash"].as_str().unwrap().len(), 64);
        assert_eq!(data["approval_receipt"]["agent_id"], "agent-1");
        assert_eq!(data["approval_receipt"]["action"], "create");
        assert_eq!(
            data["approval_receipt"]["destination_path"],
            destination.display().to_string()
        );
        assert_eq!(data["approval_receipt"]["conflict"], Value::Null);
        let audit_text = fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        assert!(audit_text.contains("preview_eligible"));
        assert!(!audit_text.contains("new.txt"));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn filesystem_mutation_is_disabled_before_platform_call() {
        let dir = temp_dir("mutation-disabled");
        fs::create_dir_all(&dir).unwrap();
        let source = dir.join("source.txt");
        fs::write(&source, "source").unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let mut policy = PolicyEngine::new();
        policy
            .register_agent(
                "agent-1".into(),
                AgentPolicy {
                    enabled: true,
                    capabilities: [Capability::FileMutation].into_iter().collect(),
                    filesystem_roots: vec![dir.clone()],
                },
            )
            .unwrap();
        let plane = ControlPlane::new(
            policy,
            AuditJournal::new(dir.join("audit.jsonl")),
            MockPlatform {
                calls: calls.clone(),
                fail_mutation: false,
            },
        );

        let response = plane.dispatch(
            "agent-1".into(),
            request(AgentOperation::FilesystemMutation {
                action: aegis_protocol::FilesystemMutationAction::Delete,
                source: Some(source.display().to_string()),
                destination: None,
                session_id: Some("session-opaque-1".into()),
                staged_artifact_id: None,
            }),
        );

        assert_eq!(response.status, aegis_protocol::ResponseStatus::Error);
        assert_eq!(response.error.unwrap().code, "mutation_disabled");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(source.exists());
        let audit = fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        assert!(audit.contains("mutation_disabled"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn mutation_busy_is_returned_before_session_validation() {
        let dir = temp_dir("mutation-busy");
        fs::create_dir_all(&dir).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let sid = "S-1-5-21-1-2-3-4";
        let sessions = Arc::new(MutationSessionStore::new(dir.join("approvals"), sid).unwrap());
        let runtime = Arc::new(MutationRuntime::new(dir.join("runtime")).unwrap());
        let runtime_for_plane = runtime.clone();
        let permit = runtime.try_acquire().unwrap();
        let mut policy = PolicyEngine::new();
        policy
            .register_agent(
                "agent-1".into(),
                AgentPolicy {
                    enabled: true,
                    capabilities: [Capability::FileMutation].into_iter().collect(),
                    filesystem_roots: vec![dir.clone()],
                },
            )
            .unwrap();
        let plane = ControlPlane::with_mutation_execution(
            policy,
            AuditJournal::new(dir.join("audit.jsonl")),
            MockPlatform {
                calls: calls.clone(),
                fail_mutation: false,
            },
            sessions,
            runtime_for_plane,
        );

        let response = plane.dispatch(
            "agent-1".into(),
            request(AgentOperation::FilesystemMutation {
                action: aegis_protocol::FilesystemMutationAction::Delete,
                source: Some(dir.join("source.txt").display().to_string()),
                destination: None,
                session_id: Some("invalid".into()),
                staged_artifact_id: None,
            }),
        );

        assert_eq!(response.status, aegis_protocol::ResponseStatus::Error);
        assert_eq!(response.error.unwrap().code, "mutation_busy");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let audit = fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        assert!(!audit.contains("mutation_intent"));
        // A rejected contender must not release the original holder's permit.
        let still_busy = runtime.try_acquire().is_none();
        drop(permit);
        let available_after_release = runtime.try_acquire().is_some();
        fs::remove_dir_all(dir).unwrap();
        assert!(still_busy);
        assert!(available_after_release);
    }

    #[test]
    fn mutation_deadline_fails_closed_before_platform_call() {
        let dir = temp_dir("mutation-deadline");
        fs::create_dir_all(&dir).unwrap();
        let approval_dir = dir.join("approvals");
        let sid = "S-1-5-21-1-2-3-4";
        let source = dir.join("source.txt");
        let binding = crate::approval_store::ApprovalBinding {
            agent_id: "agent-1".to_owned(),
            user_sid: sid.to_owned(),
            plan_hash: "b".repeat(64),
            action: "delete".to_owned(),
            source_path: Some(source.display().to_string()),
            destination_path: None,
            source_identity: Some(
                serde_json::json!({
                    "exists": true,
                    "is_directory": false,
                    "size_bytes": 6,
                    "readonly": false,
                    "volume_serial": 1,
                    "file_index": 1
                })
                .to_string(),
            ),
            destination_identity: None,
            staged_artifact_id: None,
            staged_artifact_hash: None,
            staged_artifact_len: None,
            conflict: None,
            approval_level: "user".to_owned(),
            scope: crate::approval_store::ApprovalScope::ApprovedRoots,
            protected_os: false,
        };
        let now = now_unix_ms();
        let issued = {
            let mut approvals = crate::approval_store::ApprovalStore::load(&approval_dir).unwrap();
            approvals
                .issue_persisted(binding.clone(), now, 60_000)
                .unwrap()
        };
        let sessions = Arc::new(MutationSessionStore::new(&approval_dir, sid).unwrap());
        let issued_session = sessions
            .activate(&issued.id, &issued.secret, &binding, now + 1)
            .unwrap();
        let runtime = Arc::new(MutationRuntime::with_deadline(dir.join("runtime"), 0).unwrap());
        let calls = Arc::new(AtomicUsize::new(0));
        let mut policy = PolicyEngine::new();
        policy
            .register_agent(
                "agent-1".into(),
                AgentPolicy {
                    enabled: true,
                    capabilities: [Capability::FileMutation].into_iter().collect(),
                    filesystem_roots: vec![dir.clone()],
                },
            )
            .unwrap();
        let plane = ControlPlane::with_mutation_execution(
            policy,
            AuditJournal::new(dir.join("audit.jsonl")),
            MockPlatform {
                calls: calls.clone(),
                fail_mutation: false,
            },
            sessions,
            runtime,
        );

        let response = plane.dispatch(
            "agent-1".into(),
            request(AgentOperation::FilesystemMutation {
                action: aegis_protocol::FilesystemMutationAction::Delete,
                source: Some(source.display().to_string()),
                destination: None,
                session_id: Some(issued_session.id.as_str().to_owned()),
                staged_artifact_id: None,
            }),
        );

        assert_eq!(response.status, aegis_protocol::ResponseStatus::Error);
        assert_eq!(response.error.unwrap().code, "mutation_deadline_exceeded");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(!source.exists());
        let audit = fs::read_to_string(dir.join("audit.jsonl")).unwrap();
        assert!(audit.contains("mutation_intent"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn mutation_platform_failure_marks_recovery_needed_without_source_loss() {
        let dir = temp_dir("mutation-platform-failure");
        fs::create_dir_all(&dir).unwrap();
        let source = dir.join("source.txt");
        fs::write(&source, "source").unwrap();
        let approval_dir = dir.join("approvals");
        let sid = crate::local_control::current_process_sid()
            .unwrap_or_else(|_| "S-1-5-21-1-2-3-4".to_owned());
        let binding = crate::approval_store::ApprovalBinding {
            agent_id: "agent-1".to_owned(),
            user_sid: sid.clone(),
            plan_hash: "c".repeat(64),
            action: "delete".to_owned(),
            source_path: Some(source.display().to_string()),
            destination_path: None,
            source_identity: Some(
                serde_json::json!({
                    "exists": true,
                    "is_directory": false,
                    "size_bytes": 6,
                    "readonly": false,
                    "volume_serial": 1,
                    "file_index": 1
                })
                .to_string(),
            ),
            destination_identity: None,
            staged_artifact_id: None,
            staged_artifact_hash: None,
            staged_artifact_len: None,
            conflict: None,
            approval_level: "user".to_owned(),
            scope: crate::approval_store::ApprovalScope::ApprovedRoots,
            protected_os: false,
        };
        let now = now_unix_ms();
        let issued = {
            let mut approvals = crate::approval_store::ApprovalStore::load(&approval_dir).unwrap();
            approvals
                .issue_persisted(binding.clone(), now, 60_000)
                .unwrap()
        };
        let sessions = Arc::new(MutationSessionStore::new(&approval_dir, &sid).unwrap());
        let issued_session = sessions
            .activate(&issued.id, &issued.secret, &binding, now + 1)
            .unwrap();
        let runtime = Arc::new(MutationRuntime::new(dir.join("runtime")).unwrap());
        let calls = Arc::new(AtomicUsize::new(0));
        let mut policy = PolicyEngine::new();
        policy
            .register_agent(
                "agent-1".into(),
                AgentPolicy {
                    enabled: true,
                    capabilities: [Capability::FileMutation].into_iter().collect(),
                    filesystem_roots: vec![dir.clone()],
                },
            )
            .unwrap();
        let plane = ControlPlane::with_mutation_execution(
            policy,
            AuditJournal::new(dir.join("audit.jsonl")),
            MockPlatform {
                calls: calls.clone(),
                fail_mutation: true,
            },
            sessions,
            runtime,
        );

        let response = plane.dispatch(
            "agent-1".into(),
            request(AgentOperation::FilesystemMutation {
                action: aegis_protocol::FilesystemMutationAction::Delete,
                source: Some(source.display().to_string()),
                destination: None,
                session_id: Some(issued_session.id.as_str().to_owned()),
                staged_artifact_id: None,
            }),
        );

        assert_eq!(response.status, aegis_protocol::ResponseStatus::Error);
        assert_eq!(
            response.error.unwrap().code,
            "mutation_test_platform_failed"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(source.exists());
        let transaction_path = fs::read_dir(dir.join("runtime").join("transactions"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.extension().and_then(|value| value.to_str()) == Some("json"))
            .unwrap();
        let transaction = fs::read_to_string(transaction_path).unwrap();
        assert!(transaction.contains(r#""state":"recovery_needed""#));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn enabled_mutation_executes_once_and_rejects_session_replay() {
        let dir = temp_dir("mutation-enabled");
        fs::create_dir_all(&dir).unwrap();
        let source = dir.join("source.txt");
        fs::write(&source, "source").unwrap();
        let audit_path = dir.join("audit.jsonl");
        let approval_dir = dir.join("approvals");
        let sid = crate::local_control::current_process_sid()
            .unwrap_or_else(|_| "S-1-5-21-1-2-3-4".to_owned());
        let source_identity = serde_json::json!({
            "exists": true,
            "is_directory": false,
            "size_bytes": 6,
            "readonly": false,
            "volume_serial": 1,
            "file_index": 1
        })
        .to_string();
        let binding = crate::approval_store::ApprovalBinding {
            agent_id: "agent-1".to_owned(),
            user_sid: sid.clone(),
            plan_hash: "a".repeat(64),
            action: "delete".to_owned(),
            source_path: Some(source.display().to_string()),
            destination_path: None,
            source_identity: Some(source_identity),
            destination_identity: None,
            staged_artifact_id: None,
            staged_artifact_hash: None,
            staged_artifact_len: None,
            conflict: None,
            approval_level: "user".to_owned(),
            scope: crate::approval_store::ApprovalScope::ApprovedRoots,
            protected_os: false,
        };
        let now = now_unix_ms();
        let mut approvals = crate::approval_store::ApprovalStore::load(&approval_dir).unwrap();
        let issued = approvals
            .issue_persisted(binding.clone(), now, 60_000)
            .unwrap();
        let sessions = Arc::new(MutationSessionStore::new(&approval_dir, &sid).unwrap());
        let issued_session = sessions
            .activate(&issued.id, &issued.secret, &binding, now + 1)
            .unwrap();
        let runtime = Arc::new(MutationRuntime::new(dir.join("runtime")).unwrap());
        let calls = Arc::new(AtomicUsize::new(0));
        let mut policy = PolicyEngine::new();
        policy
            .register_agent(
                "agent-1".into(),
                AgentPolicy {
                    enabled: true,
                    capabilities: [Capability::FileMutation].into_iter().collect(),
                    filesystem_roots: vec![dir.clone()],
                },
            )
            .unwrap();
        let plane = ControlPlane::with_mutation_execution(
            policy,
            AuditJournal::new(audit_path.clone()),
            MockPlatform {
                calls: calls.clone(),
                fail_mutation: false,
            },
            sessions,
            runtime,
        );
        let operation = AgentOperation::FilesystemMutation {
            action: aegis_protocol::FilesystemMutationAction::Delete,
            source: Some(source.display().to_string()),
            destination: None,
            session_id: Some(issued_session.id.as_str().to_owned()),
            staged_artifact_id: None,
        };

        let response = plane.dispatch("agent-1".into(), request(operation.clone()));

        assert_eq!(response.status, aegis_protocol::ResponseStatus::Ok);
        assert!(!source.exists());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            response.data.as_ref().unwrap()["outcome"],
            "mutation_succeeded"
        );
        let audit = fs::read_to_string(&audit_path).unwrap();
        assert!(audit.contains("mutation_intent"));
        assert!(audit.contains("mutation_completed"));

        let replay = plane.dispatch("agent-1".into(), request(operation));

        assert_eq!(replay.status, aegis_protocol::ResponseStatus::Error);
        assert_eq!(replay.error.unwrap().code, "approval_session_replayed");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn authorized_file_metadata_is_executed_with_scoped_roots() {
        let dir = temp_dir("not-implemented");
        fs::create_dir_all(&dir).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let target = dir.join("metadata.txt");
        fs::write(&target, "test metadata").unwrap();
        let mut policy = PolicyEngine::new();
        policy
            .register_agent(
                "agent-1".into(),
                AgentPolicy {
                    enabled: true,
                    capabilities: [Capability::FileMetadataRead].into_iter().collect(),
                    filesystem_roots: vec![dir.clone()],
                },
            )
            .unwrap();
        let plane = ControlPlane::new(
            policy,
            AuditJournal::new(dir.join("audit.jsonl")),
            MockPlatform {
                calls: calls.clone(),
                fail_mutation: false,
            },
        );
        let response = plane.dispatch(
            "agent-1".into(),
            request(AgentOperation::FileMetadata {
                path: target.display().to_string(),
            }),
        );
        assert_eq!(response.status, aegis_protocol::ResponseStatus::Ok);
        assert_eq!(response.data.unwrap()["size_bytes"], 12);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        fs::remove_dir_all(dir).unwrap();
    }
}
