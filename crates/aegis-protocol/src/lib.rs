//! Versioned, agent-independent JSON protocol for AegisOS.
//!
//! Agent identity is deliberately absent from the request body. A transport
//! authenticates the caller and supplies the identity separately.

use aegis_core::{AgentId, Capability, OperationRequest};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const API_VERSION: u16 = 1;
pub const MAX_REQUEST_ID_BYTES: usize = 128;
pub const MAX_TARGET_PATH_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", content = "parameters", rename_all = "snake_case")]
pub enum AgentOperation {
    SystemInfo,
    ProcessList,
    FileMetadata { path: String },
}

impl AgentOperation {
    pub const fn capability(&self) -> Capability {
        match self {
            Self::SystemInfo => Capability::SystemInfoRead,
            Self::ProcessList => Capability::ProcessListRead,
            Self::FileMetadata { .. } => Capability::FileMetadataRead,
        }
    }

    fn target(&self) -> Option<PathBuf> {
        match self {
            Self::SystemInfo | Self::ProcessList => None,
            Self::FileMetadata { path } => Some(PathBuf::from(path)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRequest {
    pub api_version: u16,
    pub request_id: String,
    #[serde(flatten)]
    pub operation: AgentOperation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestValidationError {
    UnsupportedVersion,
    MissingRequestId,
    RequestIdTooLong,
    EmptyTarget,
    TargetTooLong,
}

impl std::fmt::Display for RequestValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::UnsupportedVersion => "unsupported_api_version",
            Self::MissingRequestId => "request_id_required",
            Self::RequestIdTooLong => "request_id_too_long",
            Self::EmptyTarget => "target_required",
            Self::TargetTooLong => "target_too_long",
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
        if self.request_id.trim().is_empty() {
            return Err(RequestValidationError::MissingRequestId);
        }
        if self.request_id.len() > MAX_REQUEST_ID_BYTES {
            return Err(RequestValidationError::RequestIdTooLong);
        }
        if let AgentOperation::FileMetadata { path } = &self.operation {
            if path.trim().is_empty() {
                return Err(RequestValidationError::EmptyTarget);
            }
            if path.len() > MAX_TARGET_PATH_BYTES {
                return Err(RequestValidationError::TargetTooLong);
            }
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
        })
    }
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
            request_id: request_id.into(),
            status: ResponseStatus::Ok,
            data: Some(data),
            error: None,
        }
    }

    pub fn denied(request_id: impl Into<String>, code: impl Into<String>) -> Self {
        Self {
            api_version: API_VERSION,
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
            request_id: "req-003".into(),
            operation: AgentOperation::SystemInfo,
        };
        assert_eq!(
            request.validate(),
            Err(RequestValidationError::UnsupportedVersion)
        );
    }

    #[test]
    fn empty_and_oversized_request_ids_are_rejected() {
        let mut request = AgentRequest {
            api_version: API_VERSION,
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
    fn response_does_not_leak_internal_details_on_failure() {
        let response = AgentResponse::failure("req-005", "internal_error");
        let json = serde_json::to_string(&response).unwrap();
        assert!(!json.contains("stack"));
        assert!(!json.contains("C:\\"));
        assert_eq!(response.status, ResponseStatus::Error);
    }
}
