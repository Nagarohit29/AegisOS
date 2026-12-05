//! Versioned, agent-independent JSON protocol for AegisOS.
//!
//! Agent identity is deliberately absent from the request body. A transport
//! authenticates the caller and supplies the identity separately.

pub use aegis_core::FilesystemMutationAction;
use aegis_core::{AgentId, Capability, FilesystemPreviewAction, OperationRequest};

pub type PreviewAction = FilesystemPreviewAction;
pub type MutationAction = FilesystemMutationAction;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const API_VERSION: u16 = 1;
pub const CAPABILITY_CONTRACT_VERSION: u16 = 1;
pub const MAX_REQUEST_ID_BYTES: usize = 128;
pub const MAX_TARGET_PATH_BYTES: usize = 32 * 1024;
pub const MAX_SESSION_ID_BYTES: usize = 128;
pub const MAX_STAGED_ARTIFACT_ID_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", content = "parameters", rename_all = "snake_case")]
pub enum AgentOperation {
    SystemInfo,
    ProcessList,
    FileMetadata {
        path: String,
    },
    FilesystemPreview {
        action: PreviewAction,
        source: Option<String>,
        destination: Option<String>,
    },
    FilesystemMutation {
        action: MutationAction,
        source: Option<String>,
        destination: Option<String>,
        session_id: Option<String>,
        staged_artifact_id: Option<String>,
    },
}

impl AgentOperation {
    pub const fn capability(&self) -> Capability {
        match self {
            Self::SystemInfo => Capability::SystemInfoRead,
            Self::ProcessList => Capability::ProcessListRead,
            Self::FileMetadata { .. } => Capability::FileMetadataRead,
            Self::FilesystemPreview { .. } => Capability::FilePreviewRead,
            Self::FilesystemMutation { .. } => Capability::FileMutation,
        }
    }

    fn target(&self) -> Option<PathBuf> {
        match self {
            Self::SystemInfo | Self::ProcessList => None,
            Self::FileMetadata { path } => Some(PathBuf::from(path)),
            Self::FilesystemPreview { source, .. } | Self::FilesystemMutation { source, .. } => {
                source.as_deref().map(PathBuf::from)
            }
        }
    }

    fn destination(&self) -> Option<PathBuf> {
        match self {
            Self::FilesystemPreview { destination, .. }
            | Self::FilesystemMutation { destination, .. } => {
                destination.as_deref().map(PathBuf::from)
            }
            Self::SystemInfo | Self::ProcessList | Self::FileMetadata { .. } => None,
        }
    }

    fn preview_action(&self) -> Option<FilesystemPreviewAction> {
        match self {
            Self::FilesystemPreview { action, .. } => Some(*action),
            Self::SystemInfo
            | Self::ProcessList
            | Self::FileMetadata { .. }
            | Self::FilesystemMutation { .. } => None,
        }
    }

    fn mutation_action(&self) -> Option<FilesystemMutationAction> {
        match self {
            Self::FilesystemMutation { action, .. } => Some(*action),
            Self::SystemInfo
            | Self::ProcessList
            | Self::FileMetadata { .. }
            | Self::FilesystemPreview { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRequest {
    pub api_version: u16,
    #[serde(default = "default_capability_contract_version")]
    pub contract_version: u16,
    pub request_id: String,
    #[serde(flatten)]
    pub operation: AgentOperation,
}

fn default_capability_contract_version() -> u16 {
    CAPABILITY_CONTRACT_VERSION
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestValidationError {
    UnsupportedVersion,
    UnsupportedCapabilityContractVersion,
    MissingRequestId,
    RequestIdTooLong,
    EmptyTarget,
    TargetTooLong,
    TargetMustBeAbsolute,
    PreviewSourceRequired,
    PreviewSourceUnexpected,
    PreviewDestinationRequired,
    PreviewDestinationUnexpected,
    MutationSessionRequired,
    MutationSessionTooLong,
    MutationArtifactRequired,
    MutationArtifactUnexpected,
    MutationArtifactTooLong,
}

impl std::fmt::Display for RequestValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::UnsupportedVersion => "unsupported_api_version",
            Self::UnsupportedCapabilityContractVersion => "unsupported_capability_contract_version",
            Self::MissingRequestId => "request_id_required",
            Self::RequestIdTooLong => "request_id_too_long",
            Self::EmptyTarget => "target_required",
            Self::TargetTooLong => "target_too_long",
            Self::TargetMustBeAbsolute => "target_must_be_absolute",
            Self::PreviewSourceRequired => "preview_source_required",
            Self::PreviewSourceUnexpected => "preview_source_unexpected",
            Self::PreviewDestinationRequired => "preview_destination_required",
            Self::PreviewDestinationUnexpected => "preview_destination_unexpected",
            Self::MutationSessionRequired => "mutation_session_required",
            Self::MutationSessionTooLong => "mutation_session_too_long",
            Self::MutationArtifactRequired => "mutation_artifact_required",
            Self::MutationArtifactUnexpected => "mutation_artifact_unexpected",
            Self::MutationArtifactTooLong => "mutation_artifact_too_long",
        };
        f.write_str(message)
    }
}

impl std::error::Error for RequestValidationError {}

impl AgentRequest {
    pub fn validate(&self) -> Result<(), RequestValidationError> {
        if self.api_version != API_VERSION {
            return Err(RequestValidationError::UnsupportedVersion);
        }
        if self.contract_version != CAPABILITY_CONTRACT_VERSION {
            return Err(RequestValidationError::UnsupportedCapabilityContractVersion);
        }
        if self.request_id.trim().is_empty() {
            return Err(RequestValidationError::MissingRequestId);
        }
        if self.request_id.len() > MAX_REQUEST_ID_BYTES {
            return Err(RequestValidationError::RequestIdTooLong);
        }
        match &self.operation {
            AgentOperation::FileMetadata { path } => {
                validate_path(path)?;
            }
            AgentOperation::FilesystemPreview {
                action,
                source,
                destination,
            } => {
                let source_required = matches!(
                    action,
                    PreviewAction::Replace | PreviewAction::Move | PreviewAction::Delete
                );
                let destination_required = matches!(
                    action,
                    PreviewAction::Create | PreviewAction::Replace | PreviewAction::Move
                );
                if source_required && source.is_none() {
                    return Err(RequestValidationError::PreviewSourceRequired);
                }
                if !source_required && source.is_some() {
                    return Err(RequestValidationError::PreviewSourceUnexpected);
                }
                if destination_required && destination.is_none() {
                    return Err(RequestValidationError::PreviewDestinationRequired);
                }
                if !destination_required && destination.is_some() {
                    return Err(RequestValidationError::PreviewDestinationUnexpected);
                }
                if let Some(source) = source {
                    validate_path(source)?;
                }
                if let Some(destination) = destination {
                    validate_path(destination)?;
                }
            }
            AgentOperation::FilesystemMutation {
                action,
                source,
                destination,
                session_id,
                staged_artifact_id,
            } => {
                let source_required = matches!(
                    action,
                    MutationAction::Replace | MutationAction::Move | MutationAction::Delete
                );
                let destination_required = matches!(
                    action,
                    MutationAction::Create | MutationAction::Replace | MutationAction::Move
                );
                let artifact_required =
                    matches!(action, MutationAction::Create | MutationAction::Replace);

                let Some(session_id) = session_id
                    .as_deref()
                    .filter(|value| !value.trim().is_empty())
                else {
                    return Err(RequestValidationError::MutationSessionRequired);
                };
                if session_id.len() > MAX_SESSION_ID_BYTES {
                    return Err(RequestValidationError::MutationSessionTooLong);
                }
                if source_required && source.is_none() {
                    return Err(RequestValidationError::PreviewSourceRequired);
                }
                if !source_required && source.is_some() {
                    return Err(RequestValidationError::PreviewSourceUnexpected);
                }
                if destination_required && destination.is_none() {
                    return Err(RequestValidationError::PreviewDestinationRequired);
                }
                if !destination_required && destination.is_some() {
                    return Err(RequestValidationError::PreviewDestinationUnexpected);
                }
                if artifact_required {
                    let Some(artifact_id) = staged_artifact_id
                        .as_deref()
                        .filter(|value| !value.trim().is_empty())
                    else {
                        return Err(RequestValidationError::MutationArtifactRequired);
                    };
                    if artifact_id.len() > MAX_STAGED_ARTIFACT_ID_BYTES {
                        return Err(RequestValidationError::MutationArtifactTooLong);
                    }
                } else if staged_artifact_id.is_some() {
                    return Err(RequestValidationError::MutationArtifactUnexpected);
                }
                if let Some(source) = source {
                    validate_path(source)?;
                }
                if let Some(destination) = destination {
                    validate_path(destination)?;
                }
            }
            AgentOperation::SystemInfo | AgentOperation::ProcessList => {}
        }
        Ok(())
    }

    /// Bind a validated payload to the identity authenticated by the transport.
    /// Never populate the agent identity from untrusted JSON supplied by a model.
    pub fn into_core_request(
        self,
        authenticated_agent_id: AgentId,
    ) -> Result<OperationRequest, RequestValidationError> {
        self.validate()?;
        Ok(OperationRequest {
            request_id: self.request_id,
            agent_id: authenticated_agent_id,
            capability: self.operation.capability(),
            target: self.operation.target(),
            destination: self.operation.destination(),
            preview_action: self.operation.preview_action(),
            mutation_action: self.operation.mutation_action(),
        })
    }
}

fn validate_path(path: &str) -> Result<(), RequestValidationError> {
    if path.trim().is_empty() {
        return Err(RequestValidationError::EmptyTarget);
    }
    if path.len() > MAX_TARGET_PATH_BYTES {
        return Err(RequestValidationError::TargetTooLong);
    }
    if !PathBuf::from(path).is_absolute() {
        return Err(RequestValidationError::TargetMustBeAbsolute);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseStatus {
    Ok,
    Denied,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentResponse {
    pub api_version: u16,
    #[serde(default = "default_capability_contract_version")]
    pub contract_version: u16,
    pub request_id: String,
    pub status: ResponseStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ApiError>,
}

impl AgentResponse {
    pub fn success(request_id: impl Into<String>, data: serde_json::Value) -> Self {
        Self {
            api_version: API_VERSION,
            contract_version: CAPABILITY_CONTRACT_VERSION,
            request_id: request_id.into(),
            status: ResponseStatus::Ok,
            data: Some(data),
            error: None,
        }
    }

    pub fn denied(request_id: impl Into<String>, code: impl Into<String>) -> Self {
        Self {
            api_version: API_VERSION,
            contract_version: CAPABILITY_CONTRACT_VERSION,
            request_id: request_id.into(),
            status: ResponseStatus::Denied,
            data: None,
            error: Some(ApiError {
                code: code.into(),
                message: "The requested capability is not authorized.".into(),
            }),
        }
    }

    pub fn failure(request_id: impl Into<String>, code: impl Into<String>) -> Self {
        Self {
            api_version: API_VERSION,
            contract_version: CAPABILITY_CONTRACT_VERSION,
            request_id: request_id.into(),
            status: ResponseStatus::Error,
            data: None,
            error: Some(ApiError {
                code: code.into(),
                message: "The request could not be completed.".into(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trips_as_stable_json() {
        let request = AgentRequest {
            api_version: API_VERSION,
            contract_version: CAPABILITY_CONTRACT_VERSION,
            request_id: "req-001".into(),
            operation: AgentOperation::ProcessList,
        };
        let json = serde_json::to_string(&request).unwrap();
        let parsed: AgentRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, request);
    }

    #[test]
    fn authenticated_identity_is_not_taken_from_request_body() {
        let request = AgentRequest {
            api_version: API_VERSION,
            contract_version: CAPABILITY_CONTRACT_VERSION,
            request_id: "req-002".into(),
            operation: AgentOperation::SystemInfo,
        };
        let core_request = request
            .into_core_request("transport-authenticated-agent".into())
            .unwrap();
        assert_eq!(core_request.agent_id, "transport-authenticated-agent");
        assert_eq!(core_request.capability, Capability::SystemInfoRead);
    }

    #[test]
    fn unsupported_api_version_is_rejected() {
        let request = AgentRequest {
            api_version: API_VERSION + 1,
            contract_version: CAPABILITY_CONTRACT_VERSION,
            request_id: "req-003".into(),
            operation: AgentOperation::SystemInfo,
        };
        assert_eq!(
            request.validate(),
            Err(RequestValidationError::UnsupportedVersion)
        );
    }

    #[test]
    fn unsupported_capability_contract_version_is_rejected() {
        let request = AgentRequest {
            api_version: API_VERSION,
            contract_version: CAPABILITY_CONTRACT_VERSION + 1,
            request_id: "req-contract-version".into(),
            operation: AgentOperation::SystemInfo,
        };
        assert_eq!(
            request.validate(),
            Err(RequestValidationError::UnsupportedCapabilityContractVersion)
        );
    }

    #[test]
    fn old_requests_default_to_the_current_capability_contract_version() {
        let request: AgentRequest = serde_json::from_str(
            r#"{"api_version":1,"request_id":"req-old","operation":"system_info"}"#,
        )
        .unwrap();
        assert_eq!(request.contract_version, CAPABILITY_CONTRACT_VERSION);
        request.validate().unwrap();
    }

    #[test]
    fn responses_carry_the_capability_contract_version() {
        let response = AgentResponse::success("req-response-version", serde_json::json!({}));
        assert_eq!(response.contract_version, CAPABILITY_CONTRACT_VERSION);
    }

    #[test]
    fn empty_and_oversized_request_ids_are_rejected() {
        let mut request = AgentRequest {
            api_version: API_VERSION,
            contract_version: CAPABILITY_CONTRACT_VERSION,
            request_id: String::new(),
            operation: AgentOperation::SystemInfo,
        };
        assert_eq!(
            request.validate(),
            Err(RequestValidationError::MissingRequestId)
        );
        request.request_id = "x".repeat(MAX_REQUEST_ID_BYTES + 1);
        assert_eq!(
            request.validate(),
            Err(RequestValidationError::RequestIdTooLong)
        );
    }

    #[test]
    fn filesystem_target_is_required_and_bounded() {
        let mut request = AgentRequest {
            api_version: API_VERSION,
            contract_version: CAPABILITY_CONTRACT_VERSION,
            request_id: "req-004".into(),
            operation: AgentOperation::FileMetadata { path: "  ".into() },
        };
        assert_eq!(request.validate(), Err(RequestValidationError::EmptyTarget));
        request.operation = AgentOperation::FileMetadata {
            path: "x".repeat(MAX_TARGET_PATH_BYTES + 1),
        };
        assert_eq!(
            request.validate(),
            Err(RequestValidationError::TargetTooLong)
        );
    }

    #[test]
    fn filesystem_preview_requires_action_specific_paths() {
        let request = AgentRequest {
            api_version: API_VERSION,
            contract_version: CAPABILITY_CONTRACT_VERSION,
            request_id: "req-preview".into(),
            operation: AgentOperation::FilesystemPreview {
                action: PreviewAction::Create,
                source: None,
                destination: None,
            },
        };
        assert_eq!(
            request.validate(),
            Err(RequestValidationError::PreviewDestinationRequired)
        );
    }

    #[test]
    fn filesystem_preview_rejects_relative_paths() {
        let request = AgentRequest {
            api_version: API_VERSION,
            contract_version: CAPABILITY_CONTRACT_VERSION,
            request_id: "req-preview-relative".into(),
            operation: AgentOperation::FilesystemPreview {
                action: PreviewAction::Delete,
                source: Some("relative.txt".into()),
                destination: None,
            },
        };
        assert_eq!(
            request.validate(),
            Err(RequestValidationError::TargetMustBeAbsolute)
        );
    }

    #[test]
    fn filesystem_mutation_requires_session_and_artifact_without_accepting_secrets() {
        let destination = if cfg!(windows) {
            "C:\\approved\\new.txt"
        } else {
            "/approved/new.txt"
        };
        let mut request = AgentRequest {
            api_version: API_VERSION,
            contract_version: CAPABILITY_CONTRACT_VERSION,
            request_id: "req-mutation".into(),
            operation: AgentOperation::FilesystemMutation {
                action: FilesystemMutationAction::Create,
                source: None,
                destination: Some(destination.into()),
                session_id: None,
                staged_artifact_id: None,
            },
        };
        assert_eq!(
            request.validate(),
            Err(RequestValidationError::MutationSessionRequired)
        );

        request.operation = AgentOperation::FilesystemMutation {
            action: FilesystemMutationAction::Create,
            source: None,
            destination: Some(destination.into()),
            session_id: Some("session-opaque-1".into()),
            staged_artifact_id: None,
        };
        assert_eq!(
            request.validate(),
            Err(RequestValidationError::MutationArtifactRequired)
        );

        request.operation = AgentOperation::FilesystemMutation {
            action: FilesystemMutationAction::Create,
            source: None,
            destination: Some(destination.into()),
            session_id: Some("session-opaque-1".into()),
            staged_artifact_id: Some("artifact-opaque-1".into()),
        };
        request.validate().unwrap();

        let json = serde_json::to_string(&request).unwrap();
        assert!(json.contains("session_id"));
        assert!(!json.contains("approval_secret"));
        assert!(!json.contains("user_approval_secret"));
    }

    #[test]
    fn response_does_not_leak_internal_details_on_failure() {
        let response = AgentResponse::failure("req-005", "internal_error");
        let json = serde_json::to_string(&response).unwrap();
        assert!(!json.contains("stack"));
        assert!(!json.contains("C:\\"));
        assert_eq!(response.status, ResponseStatus::Error);
    }
}
