//! Refusal-first boundary for the isolated mutation broker.
//!
//! The broker is deliberately separate from the audit broker. It accepts only
//! an already approved, bounded mutation request, verifies the local pipe peer
//! and the request's execution preconditions, and remains disabled by default.
//! The actual mutation authority stays in the runtime transaction pipeline and
//! the handle-pinned Windows adapter; this crate does not create a second
//! policy engine or audit journal.

#[cfg(windows)]
use aegis_core::AuditSink;
use aegis_core::{
    AuditEvent, AuditPhase, Capability, FilesystemMutationAction, MutationPlan, PolicyDecision,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io;
use std::path::{Path, PathBuf};

pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\AegisOS.Mutation.v1";
pub const DEFAULT_AUDIT_PIPE_NAME: &str = aegis_audit::pipe::DEFAULT_PIPE_NAME;
pub const PROTOCOL_VERSION: u8 = 1;
pub const MAX_FRAME_BYTES: usize = 64 * 1024;

const MAX_ID_BYTES: usize = 128;
const MAX_SID_BYTES: usize = 184;
const MAX_PATH_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerConfig {
    pub enabled: bool,
    pub client_sid: String,
    pub service_sid: String,
    pub pipe_name: String,
}

impl BrokerConfig {
    pub fn new(
        enabled: bool,
        client_sid: impl Into<String>,
        service_sid: impl Into<String>,
        pipe_name: impl Into<String>,
    ) -> io::Result<Self> {
        let client_sid = client_sid.into();
        let service_sid = service_sid.into();
        let pipe_name = pipe_name.into();
        if !valid_sid(&client_sid) || !valid_sid(&service_sid) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid configured client or service SID",
            ));
        }
        if pipe_name.is_empty()
            || pipe_name.len() > MAX_PATH_BYTES
            || !pipe_name.starts_with(r"\\.\pipe\")
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid mutation broker pipe name",
            ));
        }
        Ok(Self {
            enabled,
            client_sid,
            service_sid,
            pipe_name,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipePeerIdentity {
    pub authenticated: bool,
    pub local: bool,
    pub sid: Option<String>,
    pub session_id: Option<u32>,
}

impl PipePeerIdentity {
    pub fn authenticated_local(sid: impl Into<String>) -> Self {
        Self {
            authenticated: true,
            local: true,
            sid: Some(sid.into()),
            session_id: None,
        }
    }

    pub const fn unauthenticated() -> Self {
        Self {
            authenticated: false,
            local: false,
            sid: None,
            session_id: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutationBrokerRequest {
    pub version: u8,
    pub request_id: String,
    pub agent_id: String,
    pub user_sid: String,
    pub session_id: String,
    pub approval_id: String,
    pub plan_hash: String,
    pub plan_digest: String,
    pub audit_correlation_id: String,
    pub audit_intent_id: Option<String>,
    pub approval_expires_at_unix_ms: u128,
    pub deadline_unix_ms: u128,
    pub protected_os: bool,
    pub plan: MutationPlan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrokerStatus {
    Completed,
    Rejected,
    Conflict,
    Disabled,
    Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutationBrokerResponse {
    pub request_id: String,
    pub status: BrokerStatus,
    pub code: String,
}

impl MutationBrokerResponse {
    fn rejected(request_id: impl Into<String>, error: BrokerError) -> Self {
        let status = if error == BrokerError::Conflict {
            BrokerStatus::Conflict
        } else {
            BrokerStatus::Rejected
        };
        Self {
            request_id: request_id.into(),
            status,
            code: error.code().to_owned(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokerError {
    InvalidVersion,
    InvalidRequest,
    UnauthenticatedClient,
    RemoteClientRejected,
    ClientSidMismatch,
    ServiceIdentityMismatch,
    MutationDisabled,
    MissingAuditIntent,
    ApprovalExpired,
    DeadlineExpired,
    ProtectedOsTarget,
    ApprovedRootEscape,
    Conflict,
    ExecutionUnavailable,
}

impl BrokerError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidVersion => "mutation_protocol_version_unsupported",
            Self::InvalidRequest => "mutation_request_invalid",
            Self::UnauthenticatedClient => "mutation_client_unauthenticated",
            Self::RemoteClientRejected => "mutation_remote_client_rejected",
            Self::ClientSidMismatch => "mutation_client_sid_mismatch",
            Self::ServiceIdentityMismatch => "mutation_service_identity_mismatch",
            Self::MutationDisabled => "mutation_disabled",
            Self::MissingAuditIntent => "mutation_audit_intent_required",
            Self::ApprovalExpired => "mutation_approval_expired",
            Self::DeadlineExpired => "mutation_deadline_expired",
            Self::ProtectedOsTarget => "protected_os_mutation_disabled",
            Self::ApprovedRootEscape => "target_outside_approved_root",
            Self::Conflict => "destination_conflict",
            Self::ExecutionUnavailable => "mutation_execution_unavailable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedMutation {
    pub request_id: String,
    pub plan: MutationPlan,
}

#[derive(Debug, Clone)]
pub struct MutationBroker {
    config: BrokerConfig,
}

impl MutationBroker {
    pub fn new(config: BrokerConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &BrokerConfig {
        &self.config
    }

    /// Validate the service identity before the broker begins accepting work.
    /// The service account is intentionally independent from AegisAuditBroker.
    pub fn validate_service_identity(&self, actual_sid: &str) -> Result<(), BrokerError> {
        if actual_sid == self.config.service_sid {
            Ok(())
        } else {
            Err(BrokerError::ServiceIdentityMismatch)
        }
    }

    pub fn authorize(
        &self,
        request: &MutationBrokerRequest,
        peer: &PipePeerIdentity,
        now_unix_ms: u128,
    ) -> Result<AuthorizedMutation, BrokerError> {
        if !self.config.enabled {
            return Err(BrokerError::MutationDisabled);
        }
        if !peer.authenticated {
            return Err(BrokerError::UnauthenticatedClient);
        }
        if !peer.local {
            return Err(BrokerError::RemoteClientRejected);
        }
        if peer.sid.as_deref() != Some(self.config.client_sid.as_str())
            || peer.sid.as_deref() != Some(request.user_sid.as_str())
        {
            return Err(BrokerError::ClientSidMismatch);
        }
        validate_request_shape(request)?;
        if request
            .audit_intent_id
            .as_deref()
            .is_none_or(|value| value.trim().is_empty())
        {
            return Err(BrokerError::MissingAuditIntent);
        }
        if now_unix_ms >= request.approval_expires_at_unix_ms {
            return Err(BrokerError::ApprovalExpired);
        }
        if now_unix_ms >= request.deadline_unix_ms {
            return Err(BrokerError::DeadlineExpired);
        }
        if request.protected_os || plan_touches_protected_os(&request.plan) {
            return Err(BrokerError::ProtectedOsTarget);
        }
        if !plan_stays_within_root(&request.plan) {
            return Err(BrokerError::ApprovedRootEscape);
        }
        Ok(AuthorizedMutation {
            request_id: request.request_id.clone(),
            plan: request.plan.clone(),
        })
    }

    /// The installed service intentionally has no live execution path yet.
    /// This keeps registration and pipe validation testable without enabling
    /// mutation for the interactive user.
    pub fn process(
        &self,
        request: &MutationBrokerRequest,
        peer: &PipePeerIdentity,
        now_unix_ms: u128,
    ) -> MutationBrokerResponse {
        match self.authorize(request, peer, now_unix_ms) {
            Ok(_) => MutationBrokerResponse {
                request_id: request.request_id.clone(),
                status: BrokerStatus::Unavailable,
                code: BrokerError::ExecutionUnavailable.code().to_owned(),
            },
            Err(error) if error == BrokerError::MutationDisabled => MutationBrokerResponse {
                request_id: bounded_id(&request.request_id),
                status: BrokerStatus::Disabled,
                code: error.code().to_owned(),
            },
            Err(error) => MutationBrokerResponse::rejected(bounded_id(&request.request_id), error),
        }
    }

    pub fn audit_event(
        &self,
        request: &MutationBrokerRequest,
        response: &MutationBrokerResponse,
        timestamp_unix_ms: u128,
    ) -> AuditEvent {
        let decision = if matches!(
            response.status,
            BrokerStatus::Completed | BrokerStatus::Unavailable
        ) {
            PolicyDecision::Allow
        } else {
            PolicyDecision::Deny(response.code.clone())
        };
        AuditEvent {
            timestamp_unix_ms,
            request_id: bounded_id(&request.request_id),
            agent_id: bounded_id(&request.agent_id),
            capability: Capability::FileMutation,
            phase: AuditPhase::Execution,
            decision,
            outcome: Some(response.code.clone()),
        }
    }
}

pub fn classify_execution_code(code: &str) -> BrokerStatus {
    if code == "destination_conflict" || code == "identity_changed" {
        BrokerStatus::Conflict
    } else if code == "mutation_disabled" {
        BrokerStatus::Disabled
    } else {
        BrokerStatus::Rejected
    }
}

pub fn plan_digest(plan: &MutationPlan) -> Result<String, serde_json::Error> {
    let bytes = serde_json::to_vec(plan)?;
    let digest = Sha256::digest(bytes);
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Exercise the same refusal-first authorization path used by the service
/// before a verification command reports the default gate state.
pub fn verify_default_gate() -> io::Result<()> {
    let broker = MutationBroker::new(BrokerConfig::new(
        false,
        "S-1-5-21-100",
        "S-1-5-80-100-200-300-400-500",
        DEFAULT_PIPE_NAME,
    )?);
    let root = PathBuf::from(r"C:\AegisOS\approved");
    let request = MutationBrokerRequest {
        version: PROTOCOL_VERSION,
        request_id: "verification-request".into(),
        agent_id: "verification-agent".into(),
        user_sid: "S-1-5-21-100".into(),
        session_id: "verification-session".into(),
        approval_id: "verification-approval".into(),
        plan_hash: "0".repeat(64),
        plan_digest: "0".repeat(64),
        audit_correlation_id: "verification-audit".into(),
        audit_intent_id: Some("verification-intent".into()),
        approval_expires_at_unix_ms: u128::MAX,
        deadline_unix_ms: u128::MAX,
        protected_os: false,
        plan: MutationPlan {
            action: FilesystemMutationAction::Move,
            approved_root: root.clone(),
            source_path: Some(root.join("source.txt")),
            destination_path: Some(root.join("destination.txt")),
            expected_source: None,
            expected_destination: None,
            staged_artifact_path: None,
            quarantine_path: None,
        },
    };
    let response = broker.process(
        &request,
        &PipePeerIdentity::authenticated_local("S-1-5-21-100"),
        0,
    );
    if !matches!(response.status, BrokerStatus::Disabled)
        || response.code != BrokerError::MutationDisabled.code()
    {
        return Err(io::Error::other(
            "mutation broker default gate did not refuse mutation",
        ));
    }
    Ok(())
}

fn validate_request_shape(request: &MutationBrokerRequest) -> Result<(), BrokerError> {
    if request.version != PROTOCOL_VERSION {
        return Err(BrokerError::InvalidVersion);
    }
    for value in [
        request.request_id.as_str(),
        request.agent_id.as_str(),
        request.user_sid.as_str(),
        request.session_id.as_str(),
        request.approval_id.as_str(),
        request.plan_hash.as_str(),
        request.plan_digest.as_str(),
        request.audit_correlation_id.as_str(),
    ] {
        if !valid_text(value, MAX_ID_BYTES) {
            return Err(BrokerError::InvalidRequest);
        }
    }
    if !valid_sid(&request.user_sid)
        || request.plan_hash.len() != 64
        || !request
            .plan_hash
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || request.plan_digest.len() != 64
        || !request
            .plan_digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(BrokerError::InvalidRequest);
    }
    if request.approval_expires_at_unix_ms == 0 || request.deadline_unix_ms == 0 {
        return Err(BrokerError::InvalidRequest);
    }
    let plan = &request.plan;
    if !plan.approved_root.is_absolute() {
        return Err(BrokerError::InvalidRequest);
    }
    for path in [
        Some(&plan.approved_root),
        plan.source_path.as_ref(),
        plan.destination_path.as_ref(),
        plan.staged_artifact_path.as_ref(),
        plan.quarantine_path.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        if path.as_os_str().is_empty()
            || path.to_string_lossy().len() > MAX_PATH_BYTES
            || path.to_string_lossy().chars().any(char::is_control)
        {
            return Err(BrokerError::InvalidRequest);
        }
    }
    if !plan_shape_is_valid(plan) {
        return Err(BrokerError::InvalidRequest);
    }
    if plan_digest(plan).map_err(|_| BrokerError::InvalidRequest)? != request.plan_digest {
        return Err(BrokerError::InvalidRequest);
    }
    Ok(())
}

fn plan_shape_is_valid(plan: &MutationPlan) -> bool {
    match plan.action {
        FilesystemMutationAction::Create | FilesystemMutationAction::Replace => {
            plan.source_path.is_none()
                && plan.destination_path.is_some()
                && plan.staged_artifact_path.is_some()
                && plan.quarantine_path.is_none()
        }
        FilesystemMutationAction::Move => {
            plan.source_path.is_some()
                && plan.destination_path.is_some()
                && plan.staged_artifact_path.is_none()
                && plan.quarantine_path.is_none()
        }
        FilesystemMutationAction::Delete => {
            plan.source_path.is_some()
                && plan.destination_path.is_none()
                && plan.staged_artifact_path.is_none()
                && plan.quarantine_path.is_some()
        }
    }
}

fn plan_stays_within_root(plan: &MutationPlan) -> bool {
    [
        Some(&plan.approved_root),
        plan.source_path.as_ref(),
        plan.destination_path.as_ref(),
        plan.staged_artifact_path.as_ref(),
        plan.quarantine_path.as_ref(),
    ]
    .into_iter()
    .flatten()
    .all(|path| path_within_root(path, &plan.approved_root))
}

fn plan_touches_protected_os(plan: &MutationPlan) -> bool {
    [
        Some(&plan.approved_root),
        plan.source_path.as_ref(),
        plan.destination_path.as_ref(),
        plan.staged_artifact_path.as_ref(),
        plan.quarantine_path.as_ref(),
    ]
    .into_iter()
    .flatten()
    .any(|path| is_protected_os_path(path))
}

fn path_within_root(path: &Path, root: &Path) -> bool {
    let path = normalized_path(path);
    let root = normalized_path(root);
    path == root || path.strip_prefix(&(root + "\\")).is_some()
}

fn normalized_path(path: &Path) -> String {
    let mut value = path.to_string_lossy().replace('/', "\\");
    while value.ends_with('\\') && value.len() > 3 {
        value.pop();
    }
    value.to_ascii_lowercase()
}

fn is_protected_os_path(path: &Path) -> bool {
    let value = normalized_path(path);
    [
        r"c:\windows",
        r"c:\program files",
        r"c:\program files (x86)",
        r"c:\boot",
        r"c:\recovery",
        r"c:\system volume information",
    ]
    .iter()
    .any(|root| value == *root || value.starts_with(&format!("{root}\\")))
}

fn valid_sid(value: &str) -> bool {
    value.len() <= MAX_SID_BYTES
        && value.strip_prefix("S-1-").is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b'-')
        })
}

fn valid_text(value: &str, max_bytes: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control)
}

fn bounded_id(value: &str) -> String {
    if valid_text(value, MAX_ID_BYTES) {
        value.to_owned()
    } else {
        "mutation-broker".to_owned()
    }
}

#[cfg(windows)]
pub fn serve_named_pipe(
    broker: std::sync::Arc<MutationBroker>,
    audit: std::sync::Arc<aegis_audit::pipe::BrokerAuditClient>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> io::Result<()> {
    use std::ptr::null_mut;
    use std::sync::atomic::Ordering;
    use std::thread;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, GetLastError,
        INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_NOWAIT, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    };

    // The explicit DACL grants only LocalSystem and the configured gateway
    // user. PIPE_REJECT_REMOTE_CLIENTS adds the kernel-level remote check.
    let sddl = format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;{})(A;;GA;;;{})",
        broker.config().client_sid,
        broker.config().service_sid
    );
    let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
    let mut descriptor = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let security = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let name: Vec<u16> = broker
        .config()
        .pipe_name
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let result = (|| {
        while !stop.load(Ordering::SeqCst) {
            let handle = unsafe {
                CreateNamedPipeW(
                    name.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    (MAX_FRAME_BYTES + 4) as u32,
                    (MAX_FRAME_BYTES + 4) as u32,
                    0,
                    &security,
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            let connected = loop {
                if stop.load(Ordering::SeqCst) {
                    break false;
                }
                let ok = unsafe { ConnectNamedPipe(handle, null_mut()) };
                if ok != 0 {
                    break true;
                }
                let error = unsafe { GetLastError() };
                if error == ERROR_PIPE_CONNECTED {
                    break true;
                }
                if error == ERROR_PIPE_LISTENING {
                    thread::sleep(std::time::Duration::from_millis(20));
                    continue;
                }
                break false;
            };
            if connected {
                let _ = handle_client(handle, &broker, &audit, &stop);
            }
            unsafe {
                DisconnectNamedPipe(handle);
                CloseHandle(handle);
            }
        }
        Ok(())
    })();
    unsafe {
        LocalFree(descriptor);
    }
    result
}

#[cfg(windows)]
fn handle_client(
    handle: windows_sys::Win32::Foundation::HANDLE,
    broker: &MutationBroker,
    audit: &aegis_audit::pipe::BrokerAuditClient,
    stop: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> io::Result<()> {
    let peer_sid = named_pipe_client_sid(handle)?;
    let peer = PipePeerIdentity::authenticated_local(peer_sid);
    let mut length = [0_u8; 4];
    if !pipe_read_exact(handle, &mut length, stop)? {
        return Ok(());
    }
    let frame_len = u32::from_le_bytes(length) as usize;
    let response = if frame_len == 0 || frame_len > MAX_FRAME_BYTES {
        MutationBrokerResponse {
            request_id: "mutation-broker".to_owned(),
            status: BrokerStatus::Rejected,
            code: BrokerError::InvalidRequest.code().to_owned(),
        }
    } else {
        let mut bytes = vec![0_u8; frame_len];
        if !pipe_read_exact(handle, &mut bytes, stop)? {
            return Ok(());
        }
        match serde_json::from_slice::<MutationBrokerRequest>(&bytes) {
            Ok(request) => {
                let response = broker.process(&request, &peer, aegis_core::now_unix_ms());
                let event = broker.audit_event(&request, &response, aegis_core::now_unix_ms());
                if audit.append(&event).is_err() {
                    MutationBrokerResponse {
                        request_id: response.request_id,
                        status: BrokerStatus::Unavailable,
                        code: "audit_unavailable".to_owned(),
                    }
                } else {
                    response
                }
            }
            Err(_) => MutationBrokerResponse {
                request_id: "mutation-broker".to_owned(),
                status: BrokerStatus::Rejected,
                code: BrokerError::InvalidRequest.code().to_owned(),
            },
        }
    };
    write_response(handle, &response)?;
    let mut ack = [0_u8; 1];
    let _ = pipe_read_exact(handle, &mut ack, stop)?;
    Ok(())
}

#[cfg(windows)]
fn pipe_read_exact(
    handle: windows_sys::Win32::Foundation::HANDLE,
    buffer: &mut [u8],
    stop: &std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> io::Result<bool> {
    use windows_sys::Win32::Foundation::{ERROR_BROKEN_PIPE, ERROR_NO_DATA, GetLastError};
    use windows_sys::Win32::Storage::FileSystem::ReadFile;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut offset = 0;
    while offset < buffer.len() {
        if stop.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(false);
        }
        let mut read = 0_u32;
        let ok = unsafe {
            ReadFile(
                handle,
                buffer[offset..].as_mut_ptr(),
                (buffer.len() - offset) as u32,
                &mut read,
                std::ptr::null_mut(),
            )
        };
        if ok != 0 {
            if read == 0 {
                std::thread::sleep(std::time::Duration::from_millis(5));
            } else {
                offset += read as usize;
            }
            continue;
        }
        let error = unsafe { GetLastError() };
        if error == ERROR_NO_DATA && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        } else if error == ERROR_BROKEN_PIPE {
            return Ok(false);
        } else {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(true)
}

#[cfg(windows)]
fn write_response(
    handle: windows_sys::Win32::Foundation::HANDLE,
    response: &MutationBrokerResponse,
) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::WriteFile;
    let bytes = serde_json::to_vec(response).map_err(io::Error::other)?;
    let mut frame = (bytes.len() as u32).to_le_bytes().to_vec();
    frame.extend_from_slice(&bytes);
    let mut offset = 0;
    while offset < frame.len() {
        let mut written = 0_u32;
        if unsafe {
            WriteFile(
                handle,
                frame[offset..].as_ptr(),
                (frame.len() - offset) as u32,
                &mut written,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "pipe write returned zero",
            ));
        }
        offset += written as usize;
    }
    Ok(())
}

#[cfg(windows)]
fn named_pipe_client_sid(handle: windows_sys::Win32::Foundation::HANDLE) -> io::Result<String> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut process_id = 0_u32;
    if unsafe { GetNamedPipeClientProcessId(handle, &mut process_id) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process_id) };
    if process.is_null() {
        return Err(io::Error::last_os_error());
    }
    let mut token = null_mut();
    let result = (|| {
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        token_to_sid(token)
    })();
    unsafe {
        CloseHandle(token);
        CloseHandle(process);
    }
    result
}

#[cfg(windows)]
pub fn current_process_sid() -> io::Result<String> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let result = token_to_sid(token);
    unsafe {
        CloseHandle(token);
    }
    result
}

#[cfg(windows)]
fn token_to_sid(token: windows_sys::Win32::Foundation::HANDLE) -> io::Result<String> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_USER, TokenUser};

    let mut required = 0_u32;
    unsafe {
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut required);
    }
    if required == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = vec![0_u8; required as usize];
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            required,
            &mut required,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let token_user = unsafe { &*(buffer.as_ptr().cast::<TOKEN_USER>()) };
    let mut sid_text = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_text) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let result = unsafe {
        let mut length = 0;
        while *sid_text.add(length) != 0 {
            length += 1;
        }
        String::from_utf16(std::slice::from_raw_parts(sid_text, length))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid SID text"))
    };
    unsafe {
        LocalFree(sid_text.cast());
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::FilesystemMutationAction;
    use aegis_runtime::mutation_transaction::{
        MutationIntent, MutationTransactionState, MutationTransactionStore,
    };
    use std::fs;
    use std::path::PathBuf;

    fn config(enabled: bool) -> BrokerConfig {
        BrokerConfig::new(
            enabled,
            "S-1-5-21-100",
            "S-1-5-80-100-200-300-400-500",
            DEFAULT_PIPE_NAME,
        )
        .unwrap()
    }

    fn test_root() -> PathBuf {
        #[cfg(windows)]
        {
            PathBuf::from(r"D:\AegisOS\approved")
        }
        #[cfg(not(windows))]
        {
            std::env::temp_dir().join("aegisos-approved")
        }
    }

    fn request(root: PathBuf) -> MutationBrokerRequest {
        let mut request = MutationBrokerRequest {
            version: PROTOCOL_VERSION,
            request_id: "request-1".into(),
            agent_id: "agent-1".into(),
            user_sid: "S-1-5-21-100".into(),
            session_id: "session-1".into(),
            approval_id: "approval-1".into(),
            plan_hash: "a".repeat(64),
            plan_digest: "0".repeat(64),
            audit_correlation_id: "audit-1".into(),
            audit_intent_id: Some("intent-1".into()),
            approval_expires_at_unix_ms: 2_000,
            deadline_unix_ms: 2_000,
            protected_os: false,
            plan: MutationPlan {
                action: FilesystemMutationAction::Move,
                approved_root: root.clone(),
                source_path: Some(root.join("source.txt")),
                destination_path: Some(root.join("destination.txt")),
                expected_source: None,
                expected_destination: None,
                staged_artifact_path: None,
                quarantine_path: None,
            },
        };
        request.plan_digest = plan_digest(&request.plan).unwrap();
        request
    }

    #[test]
    fn unauthenticated_and_remote_peers_are_rejected() {
        let broker = MutationBroker::new(config(true));
        let request = request(test_root());
        assert_eq!(
            broker.authorize(&request, &PipePeerIdentity::unauthenticated(), 1_000),
            Err(BrokerError::UnauthenticatedClient)
        );
        let remote = PipePeerIdentity {
            authenticated: true,
            local: false,
            sid: Some("S-1-5-21-100".into()),
            session_id: None,
        };
        assert_eq!(
            broker.authorize(&request, &remote, 1_000),
            Err(BrokerError::RemoteClientRejected)
        );
    }

    #[test]
    fn wrong_client_or_service_identity_is_rejected() {
        let broker = MutationBroker::new(config(true));
        let request = request(test_root());
        let wrong_client = PipePeerIdentity::authenticated_local("S-1-5-21-200");
        assert_eq!(
            broker.authorize(&request, &wrong_client, 1_000),
            Err(BrokerError::ClientSidMismatch)
        );
        assert_eq!(
            broker.validate_service_identity("S-1-5-80-100-200-300-400-501"),
            Err(BrokerError::ServiceIdentityMismatch)
        );
    }

    #[test]
    fn missing_or_stale_approval_evidence_is_rejected() {
        let broker = MutationBroker::new(config(true));
        let peer = PipePeerIdentity::authenticated_local("S-1-5-21-100");
        let mut missing = request(test_root());
        missing.audit_intent_id = None;
        assert_eq!(
            broker.authorize(&missing, &peer, 1_000),
            Err(BrokerError::MissingAuditIntent)
        );
        let mut stale = request(test_root());
        stale.approval_expires_at_unix_ms = 999;
        assert_eq!(
            broker.authorize(&stale, &peer, 1_000),
            Err(BrokerError::ApprovalExpired)
        );
    }

    #[test]
    fn protected_os_and_approved_root_escape_fail_closed() {
        let broker = MutationBroker::new(config(true));
        let peer = PipePeerIdentity::authenticated_local("S-1-5-21-100");
        #[cfg(windows)]
        let protected = request(PathBuf::from(r"C:\Windows\AegisOS"));
        #[cfg(not(windows))]
        let mut protected = request(test_root());
        #[cfg(not(windows))]
        {
            protected.protected_os = true;
        }
        assert_eq!(
            broker.authorize(&protected, &peer, 1_000),
            Err(BrokerError::ProtectedOsTarget)
        );
        let mut escaped = request(test_root());
        escaped.plan.destination_path = Some(PathBuf::from(r"D:\outside\destination.txt"));
        #[cfg(not(windows))]
        {
            escaped.plan.destination_path = Some(PathBuf::from("/outside/destination.txt"));
        }
        escaped.plan_digest = plan_digest(&escaped.plan).unwrap();
        assert_eq!(
            broker.authorize(&escaped, &peer, 1_000),
            Err(BrokerError::ApprovedRootEscape)
        );
    }

    #[test]
    fn conflict_reporting_is_explicit_and_gate_is_disabled_by_default() {
        assert_eq!(
            classify_execution_code("destination_conflict"),
            BrokerStatus::Conflict
        );
        assert_eq!(
            classify_execution_code("identity_changed"),
            BrokerStatus::Conflict
        );
        let broker = MutationBroker::new(config(false));
        let response = broker.process(
            &request(test_root()),
            &PipePeerIdentity::authenticated_local("S-1-5-21-100"),
            1_000,
        );
        assert_eq!(response.status, BrokerStatus::Disabled);
        assert_eq!(response.code, "mutation_disabled");
    }

    #[test]
    fn default_gate_probe_exercises_the_real_authorization_path() {
        verify_default_gate().unwrap();
    }

    #[test]
    fn protocol_version_and_digest_are_stable() {
        let original = request(test_root());
        let digest = plan_digest(&original.plan).unwrap();
        assert_eq!(digest.len(), 64);
        let broker = MutationBroker::new(config(true));
        let mut tampered = original.clone();
        tampered.plan.destination_path = Some(
            tampered
                .plan
                .destination_path
                .clone()
                .unwrap()
                .with_file_name("changed.txt"),
        );
        assert_eq!(
            broker.authorize(
                &tampered,
                &PipePeerIdentity::authenticated_local("S-1-5-21-100"),
                1_000
            ),
            Err(BrokerError::InvalidRequest)
        );
        let mut versioned = original;
        versioned.version = PROTOCOL_VERSION + 1;
        assert_eq!(
            broker.authorize(
                &versioned,
                &PipePeerIdentity::authenticated_local("S-1-5-21-100"),
                1_000
            ),
            Err(BrokerError::InvalidVersion)
        );
    }

    #[test]
    #[ignore = "manual release benchmark; run with --release --ignored --nocapture"]
    fn mutation_broker_authorization_latency_benchmark() {
        use std::time::Instant;

        let broker = MutationBroker::new(config(true));
        let request = request(test_root());
        let peer = PipePeerIdentity::authenticated_local("S-1-5-21-100");
        let mut samples = Vec::with_capacity(1_000);
        for _ in 0..1_000 {
            let started = Instant::now();
            assert!(broker.authorize(&request, &peer, 1_000).is_ok());
            samples.push(started.elapsed().as_micros() as u64);
        }
        samples.sort_unstable();
        let percentile =
            |percent: usize| samples[(samples.len() * percent / 100).min(samples.len() - 1)];
        println!(
            "mutation_broker_authorization_p50_us={} mutation_broker_authorization_p95_us={} mutation_broker_authorization_p99_us={}",
            percentile(50),
            percentile(95),
            percentile(99)
        );
    }

    #[test]
    fn restart_recovery_marks_inflight_transaction_without_replaying() {
        let root = std::env::temp_dir().join(format!(
            "aegisos-mutation-broker-recovery-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let store = MutationTransactionStore::new(&root).unwrap();
        let handle = store
            .begin_intent(MutationIntent {
                transaction_id: "transaction-1".into(),
                approval_id: "approval-1".into(),
                agent_id: "agent-1".into(),
                user_sid: "S-1-5-21-100".into(),
                plan_hash: "a".repeat(64),
                action: FilesystemMutationAction::Move,
                source_identity_digest: None,
                destination_identity_digest: None,
                created_at_unix_ms: 1,
            })
            .unwrap();
        drop(store);
        let restarted = MutationTransactionStore::new(&root).unwrap();
        let recovery = restarted.recover_on_startup().unwrap();
        assert_eq!(recovery.len(), 1);
        assert_eq!(recovery[0].state, MutationTransactionState::RecoveryNeeded);
        assert!(!restarted.replay_allowed(&handle).unwrap());
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(windows)]
    #[test]
    fn d_drive_isolated_root_uses_handle_pinned_adapter() {
        use aegis_core::MutationPlatform;
        use aegis_windows::WindowsMutationAdapter;

        let root = PathBuf::from(format!(
            r"D:\AegisOS\mutation-broker-test-{}",
            std::process::id()
        ));
        if !Path::new(r"D:\").exists() {
            return;
        }
        if root.exists() {
            return;
        }
        fs::create_dir_all(&root).unwrap();
        let staged = root.join("staged.txt");
        let destination = root.join("created.txt");
        fs::write(&staged, b"isolated mutation").unwrap();
        let plan = MutationPlan {
            action: FilesystemMutationAction::Create,
            approved_root: root.clone(),
            source_path: None,
            destination_path: Some(destination.clone()),
            expected_source: None,
            expected_destination: None,
            staged_artifact_path: Some(staged),
            quarantine_path: None,
        };
        WindowsMutationAdapter::new().create(&plan).unwrap();
        assert_eq!(fs::read(destination).unwrap(), b"isolated mutation");
        fs::remove_dir_all(root).unwrap();
    }
}
