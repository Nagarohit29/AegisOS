//! Request dispatcher joining transport-authenticated identity, policy,
//! platform read-only capabilities, and the audit journal.
//!
//! This crate contains no service installation or auto-start logic.

pub mod agent_store;
pub mod http_server;

use aegis_core::{
    AgentId, AgentPolicy, AuditEvent, AuditJournal, AuditPhase, Capability, PolicyDecision,
    PolicyEngine, now_unix_ms,
};
use aegis_protocol::{AgentOperation, AgentRequest, AgentResponse, RequestValidationError};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformError {
    pub code: &'static str,
}

pub trait ReadOnlyPlatform {
    fn system_info(&self) -> Result<Value, PlatformError>;
    fn process_list(&self) -> Result<Value, PlatformError>;
}

pub struct ControlPlane<P> {
    policy: PolicyEngine,
    audit: AuditJournal,
    platform: P,
}

impl<P: ReadOnlyPlatform> ControlPlane<P> {
    pub fn new(policy: PolicyEngine, audit: AuditJournal, platform: P) -> Self {
        Self {
            policy,
            audit,
            platform,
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

        let execution = match operation {
            AgentOperation::SystemInfo => self.platform.system_info(),
            AgentOperation::ProcessList => self.platform.process_list(),
            AgentOperation::FileMetadata { .. } => Err(PlatformError {
                code: "capability_not_implemented",
            }),
        };

        let (outcome, response) = match execution {
            Ok(data) => (
                "succeeded",
                AgentResponse::success(request_id.clone(), data),
            ),
            Err(error) => (
                error.code,
                AgentResponse::failure(request_id.clone(), error.code),
            ),
        };

        let completion = audit_event(
            &request_id,
            &authenticated_agent_id,
            core_request.capability,
            AuditPhase::Execution,
            PolicyDecision::Allow,
            Some(outcome.into()),
        );

        if self.audit.append(&completion).is_err() {
            // The operation is read-only today. Future mutating capabilities
            // must add transactional recovery before they can be enabled.
            return AgentResponse::failure(request_id, "audit_completion_unavailable");
        }

        response
    }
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
        RequestValidationError::MissingRequestId => "request_id_required",
        RequestValidationError::RequestIdTooLong => "request_id_too_long",
        RequestValidationError::EmptyTarget => "target_required",
        RequestValidationError::TargetTooLong => "target_too_long",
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
    }

    fn temp_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "aegisos-runtime-{label}-{}-{nonce}",
            std::process::id()
        ))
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
            MockPlatform { calls },
        )
    }

    fn request(operation: AgentOperation) -> AgentRequest {
        AgentRequest {
            api_version: aegis_protocol::API_VERSION,
            request_id: "request-1".into(),
            operation,
        }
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
            .map(|line| serde_json::from_str::<AuditEvent>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].phase, AuditPhase::Authorization);
        assert_eq!(records[1].phase, AuditPhase::Execution);
        assert_eq!(records[1].outcome.as_deref(), Some("succeeded"));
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
    fn unsupported_filesystem_operation_is_not_executed() {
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
            },
        );
        let response = plane.dispatch(
            "agent-1".into(),
            request(AgentOperation::FileMetadata {
                path: target.display().to_string(),
            }),
        );
        assert_eq!(response.status, aegis_protocol::ResponseStatus::Error);
        assert_eq!(response.error.unwrap().code, "capability_not_implemented");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        fs::remove_dir_all(dir).unwrap();
    }
}
