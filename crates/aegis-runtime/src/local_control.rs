use crate::approval_store::ApprovalBinding;
use crate::mutation_session::MutationSessionStore;
#[cfg(windows)]
use aegis_core::now_unix_ms;
use serde::{Deserialize, Serialize};
use std::io;
#[cfg(windows)]
use std::io::{Read, Write};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
#[cfg(windows)]
use zeroize::{Zeroize, Zeroizing};

pub const DEFAULT_CONTROL_PIPE_NAME: &str = r"\\.\pipe\AegisOS.Control.v1";
pub const MAX_CONTROL_FRAME_BYTES: usize = 64 * 1024;
#[cfg(windows)]
const CONTROL_PROTOCOL_VERSION: u8 = 1;
#[cfg(windows)]
const IO_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);
#[cfg(windows)]
const ACK_BYTE: u8 = 0xA6;

// Only the single-instance control pipe test starts this server.
#[cfg(all(windows, test))]
static CONTROL_BYTES_READ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    InvalidLength,
    TooLarge,
    Truncated,
}

pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, FrameError> {
    if payload.is_empty() || payload.len() > MAX_CONTROL_FRAME_BYTES {
        return Err(if payload.len() > MAX_CONTROL_FRAME_BYTES {
            FrameError::TooLarge
        } else {
            FrameError::InvalidLength
        });
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

pub fn decode_frame(frame: &[u8]) -> Result<Vec<u8>, FrameError> {
    if frame.len() < 4 {
        return Err(FrameError::Truncated);
    }
    let payload_len = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
    if payload_len == 0 {
        return Err(FrameError::InvalidLength);
    }
    if payload_len > MAX_CONTROL_FRAME_BYTES {
        return Err(FrameError::TooLarge);
    }
    if frame.len() != payload_len + 4 {
        return Err(FrameError::Truncated);
    }
    Ok(frame[4..].to_vec())
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg(windows)]
struct ActivateRequest {
    version: u8,
    approval_id: String,
    secret: String,
    binding: ApprovalBinding,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlResponse {
    pub ok: bool,
    pub session_id: Option<String>,
    pub expires_at_unix_ms: Option<u128>,
    pub error: Option<String>,
}

impl ControlResponse {
    pub fn success(session_id: &str, expires_at_unix_ms: u128) -> Self {
        Self {
            ok: true,
            session_id: Some(session_id.to_owned()),
            expires_at_unix_ms: Some(expires_at_unix_ms),
            error: None,
        }
    }

    #[cfg(windows)]
    fn failure(error: &str) -> Self {
        Self {
            ok: false,
            session_id: None,
            expires_at_unix_ms: None,
            error: Some(error.to_owned()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationReceipt {
    pub session_id: String,
    pub expires_at_unix_ms: u128,
}

pub struct ControlServer {
    stop: Arc<AtomicBool>,
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

pub fn start(
    sessions: Arc<MutationSessionStore>,
    gateway_sid: impl Into<String>,
) -> io::Result<ControlServer> {
    let gateway_sid = gateway_sid.into();
    if !valid_sid(&gateway_sid) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid gateway SID",
        ));
    }

    #[cfg(windows)]
    {
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        std::thread::Builder::new()
            .name("aegis-control-pipe".into())
            .spawn(move || {
                let _ = serve_windows_pipe(sessions, gateway_sid, thread_stop);
            })
            .map_err(io::Error::other)?;
        Ok(ControlServer { stop })
    }

    #[cfg(not(windows))]
    {
        let _ = sessions;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "local control pipe is available only on Windows",
        ))
    }
}

/// Activate through the fixed local control pipe. This build only trusts a
/// server hosted in the caller's own process. A separate gateway needs an
/// independently authenticated identity before it can receive credentials.
pub fn activate(
    pipe_name: &str,
    approval_id: &str,
    secret: &str,
    binding: ApprovalBinding,
) -> io::Result<ActivationReceipt> {
    #[cfg(windows)]
    {
        let mut pipe = connect_pipe(pipe_name)?;
        let mut request = ActivateRequest {
            version: CONTROL_PROTOCOL_VERSION,
            approval_id: approval_id.to_owned(),
            secret: secret.to_owned(),
            binding,
        };
        let request_bytes = Zeroizing::new(serde_json::to_vec(&request).map_err(io::Error::other)?);
        request.secret.zeroize();
        let frame = Zeroizing::new(encode_frame(&request_bytes).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "control request too large")
        })?);
        pipe.write_all(&frame)?;
        pipe.flush()?;

        let mut length = [0_u8; 4];
        pipe.read_exact(&mut length)?;
        let response_len = u32::from_le_bytes(length) as usize;
        if response_len == 0 || response_len > MAX_CONTROL_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid control response length",
            ));
        }
        let mut response_bytes = vec![0_u8; response_len];
        pipe.read_exact(&mut response_bytes)?;
        pipe.write_all(&[ACK_BYTE])?;
        let response: ControlResponse =
            serde_json::from_slice(&response_bytes).map_err(io::Error::other)?;
        if !response.ok {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                response
                    .error
                    .unwrap_or_else(|| "activation rejected".into()),
            ));
        }
        let session_id = response.session_id.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "activation response omitted session",
            )
        })?;
        let expires_at_unix_ms = response.expires_at_unix_ms.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "activation response omitted expiry",
            )
        })?;
        Ok(ActivationReceipt {
            session_id,
            expires_at_unix_ms,
        })
    }

    #[cfg(not(windows))]
    {
        let _ = (pipe_name, approval_id, secret, binding);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "local control pipe is available only on Windows",
        ))
    }
}

fn valid_sid(value: &str) -> bool {
    value.len() <= 184
        && value.strip_prefix("S-1-").is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b'-')
        })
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
pub fn current_process_session_id() -> io::Result<u32> {
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;

    let mut session_id = 0_u32;
    if unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session_id) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(session_id)
}

#[cfg(not(windows))]
pub fn current_process_session_id() -> io::Result<u32> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Windows process session is unavailable on this platform",
    ))
}

#[cfg_attr(not(windows), allow(dead_code))]
fn validate_local_peer_identity(expected_sid: &str, peer_sid: Option<&str>) -> io::Result<()> {
    match peer_sid {
        Some(peer_sid) if peer_sid == expected_sid => Ok(()),
        Some(_) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "local peer SID does not match the configured identity",
        )),
        None => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "local peer identity is unavailable",
        )),
    }
}

#[cfg(not(windows))]
pub fn current_process_sid() -> io::Result<String> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Windows process SID is unavailable on this platform",
    ))
}

#[cfg(windows)]
fn serve_windows_pipe(
    sessions: Arc<MutationSessionStore>,
    gateway_sid: String,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    use std::ptr::null_mut;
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

    let sddl = format!("D:P(A;;GA;;;{gateway_sid})");
    let pipe_name = DEFAULT_CONTROL_PIPE_NAME;
    #[cfg(test)]
    let (pipe_name, sddl) = match tests::CONTAINER_PIPE.get() {
        Some((name, sid)) => {
            let access = aegis_audit::pipe::LOCAL_CLIENT_ACCESS;
            (name.as_str(), format!("{sddl}(A;;0x{access:08x};;;{sid})"))
        }
        None => (pipe_name, sddl),
    };
    let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
    let mut descriptor = null_mut();
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            1,
            &mut descriptor,
            null_mut(),
        )
    };
    if converted == 0 {
        return Err(io::Error::last_os_error());
    }
    let security = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let name: Vec<u16> = pipe_name.encode_utf16().chain(Some(0)).collect();

    let result = (|| {
        while !stop.load(Ordering::SeqCst) {
            let handle = unsafe {
                CreateNamedPipeW(
                    name.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    (MAX_CONTROL_FRAME_BYTES + 4) as u32,
                    (MAX_CONTROL_FRAME_BYTES + 4) as u32,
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
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    continue;
                }
                break false;
            };

            if connected {
                let _ = handle_client(handle, &sessions, &gateway_sid, &stop);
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
    sessions: &MutationSessionStore,
    gateway_sid: &str,
    stop: &Arc<AtomicBool>,
) -> io::Result<()> {
    let client_sid = named_pipe_client_sid(handle)?;
    if validate_local_peer_identity(gateway_sid, Some(&client_sid)).is_err() {
        let _ = write_control_response(
            handle,
            &ControlResponse::failure("control_client_sid_mismatch"),
            stop,
        );
        return Ok(());
    }

    let mut length = [0_u8; 4];
    if !pipe_read_exact(handle, &mut length, stop)? {
        return Ok(());
    }
    let frame_len = u32::from_le_bytes(length) as usize;
    if frame_len == 0 || frame_len > MAX_CONTROL_FRAME_BYTES {
        return write_control_response(
            handle,
            &ControlResponse::failure("invalid_frame_length"),
            stop,
        );
    }
    let mut request_bytes = Zeroizing::new(vec![0_u8; frame_len]);
    if !pipe_read_exact(handle, &mut request_bytes, stop)? {
        return Ok(());
    }
    let request: ActivateRequest = match serde_json::from_slice::<ActivateRequest>(&request_bytes) {
        Ok(request) if request.version == CONTROL_PROTOCOL_VERSION => request,
        _ => {
            return write_control_response(
                handle,
                &ControlResponse::failure("invalid_control_request"),
                stop,
            );
        }
    };

    let mut request = request;
    let secret = Zeroizing::new(std::mem::take(&mut request.secret));
    let response = match sessions.activate(
        &request.approval_id,
        secret.as_str(),
        &request.binding,
        now_unix_ms(),
    ) {
        Ok(issued) => {
            ControlResponse::success(issued.id.as_str(), issued.binding.expires_at_unix_ms)
        }
        Err(error) => ControlResponse::failure(error.code()),
    };
    write_control_response(handle, &response, stop)
}

#[cfg(windows)]
fn verify_control_server(pipe: &std::fs::File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;

    // Query the connected handle that will carry the request. Neither the
    // pipe name nor a matching user SID identifies a trusted gateway process.
    let mut server_pid = 0;
    // SAFETY: the borrowed file keeps the handle open and server_pid is writable.
    let ok = unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut server_pid) };
    if ok == 0 || server_pid == 0 || server_pid != std::process::id() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unverified control pipe server",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn connect_pipe(name: &str) -> io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;

    if name != DEFAULT_CONTROL_PIPE_NAME {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unexpected control pipe name",
        ));
    }
    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .write(true)
        .security_qos_flags(SECURITY_IDENTIFICATION);
    let endpoint = DEFAULT_CONTROL_PIPE_NAME;
    #[cfg(test)]
    let endpoint = match tests::CONTAINER_PIPE.get() {
        Some((path, _)) => {
            options.access_mode(aegis_audit::pipe::LOCAL_CLIENT_ACCESS);
            path.as_str()
        }
        None => endpoint,
    };
    let deadline = std::time::Instant::now() + IO_DEADLINE;
    loop {
        match options.open(endpoint) {
            Ok(file) => {
                verify_control_server(&file)?;
                return Ok(file);
            }
            Err(error)
                if matches!(error.raw_os_error(), Some(2 | 231))
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(windows)]
fn write_control_response(
    handle: windows_sys::Win32::Foundation::HANDLE,
    response: &ControlResponse,
    stop: &Arc<AtomicBool>,
) -> io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::WriteFile;

    let bytes = serde_json::to_vec(response).map_err(io::Error::other)?;
    let frame = encode_frame(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "control response too large"))?;
    let deadline = std::time::Instant::now() + IO_DEADLINE;
    let mut offset = 0;
    while offset < frame.len() {
        let mut written = 0_u32;
        let ok = unsafe {
            WriteFile(
                handle,
                frame[offset..].as_ptr(),
                (frame.len() - offset) as u32,
                &mut written,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            use windows_sys::Win32::Foundation::{ERROR_NO_DATA, GetLastError};
            if unsafe { GetLastError() } == ERROR_NO_DATA && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(5));
                continue;
            }
            return Err(io::Error::last_os_error());
        }
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "control write returned zero",
            ));
        }
        offset += written as usize;
    }
    let mut ack = [0_u8; 1];
    if !pipe_read_exact(handle, &mut ack, stop)? {
        return Ok(());
    }
    if ack[0] != ACK_BYTE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid control acknowledgement",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn pipe_read_exact(
    handle: windows_sys::Win32::Foundation::HANDLE,
    buffer: &mut [u8],
    stop: &Arc<AtomicBool>,
) -> io::Result<bool> {
    use windows_sys::Win32::Foundation::{ERROR_BROKEN_PIPE, ERROR_NO_DATA, GetLastError};
    use windows_sys::Win32::Storage::FileSystem::ReadFile;
    let deadline = std::time::Instant::now() + IO_DEADLINE;
    let mut offset = 0;
    while offset < buffer.len() {
        if stop.load(Ordering::SeqCst) {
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
                #[cfg(test)]
                CONTROL_BYTES_READ.fetch_add(read as usize, Ordering::SeqCst);
                offset += read as usize;
            }
            continue;
        }
        let error = unsafe { GetLastError() };
        if error == ERROR_NO_DATA {
            if std::time::Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "control IPC read deadline exceeded",
                ));
            }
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

    // Only the isolated test executable can use this endpoint. Both sides
    // derive their package SID from their own token, never from the caller.
    #[cfg(windows)]
    pub(super) static CONTAINER_PIPE: std::sync::OnceLock<(String, String)> =
        std::sync::OnceLock::new();

    #[test]
    fn local_peer_identity_rejects_missing_or_mismatched_sid() {
        assert!(validate_local_peer_identity("S-1-5-21-100", None).is_err());
        assert!(validate_local_peer_identity("S-1-5-21-100", Some("S-1-5-21-200")).is_err());
        assert!(validate_local_peer_identity("S-1-5-21-100", Some("S-1-5-21-100")).is_ok());
    }

    #[test]
    fn control_frames_reject_zero_oversized_and_truncated_payloads() {
        assert_eq!(
            decode_frame(&0_u32.to_le_bytes()),
            Err(FrameError::InvalidLength)
        );
        assert_eq!(
            encode_frame(&vec![0_u8; MAX_CONTROL_FRAME_BYTES + 1]),
            Err(FrameError::TooLarge)
        );
        assert_eq!(
            decode_frame(
                &5_u32
                    .to_le_bytes()
                    .into_iter()
                    .chain([1_u8])
                    .collect::<Vec<_>>()
            ),
            Err(FrameError::Truncated)
        );
    }

    #[test]
    fn control_response_contains_only_session_metadata() {
        let response = ControlResponse::success("session-1", 9_000);
        let encoded = serde_json::to_vec(&response).unwrap();
        let text = String::from_utf8(encoded).unwrap();
        assert!(text.contains("session-1"));
        assert!(!text.contains("approval-secret-marker"));
    }

    #[cfg(windows)]
    #[test]
    fn control_client_rejects_nondefault_paths_before_opening_them() {
        for name in ["", "file.txt", r"\\.\pipe\AegisOS.Control.v1.extra"] {
            let error = connect_pipe(name).expect_err("unexpected endpoint was accepted");
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(error.to_string(), "unexpected control pipe name");
        }
    }

    #[cfg(windows)]
    #[test]
    fn control_client_rejects_unavailable_server_identity() {
        let file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        let error = verify_control_server(&file).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(error.to_string(), "unverified control pipe server");
    }

    #[cfg(windows)]
    #[test]
    fn local_control_pipe_accepts_same_user_and_keeps_session_secret_out_of_disk() {
        use crate::approval_store::{ApprovalBinding, ApprovalScope, ApprovalStore};
        use std::fs;
        use std::sync::Arc;
        use std::time::{SystemTime, UNIX_EPOCH};

        let sid = current_process_sid().unwrap();
        let binding = ApprovalBinding {
            agent_id: "agent-1".into(),
            user_sid: sid.clone(),
            plan_hash: "d".repeat(64),
            action: "move".into(),
            source_path: Some(r"C:\\approved\\source.txt".into()),
            destination_path: Some(r"C:\\approved\\destination.txt".into()),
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
        // The child has the same executable, user and session, but must
        // reject the parent's server before sending an activation request.
        const CHILD: &str = "AEGISOS_TEST_CONTROL_CLIENT";
        const VERIFIED: &str = "foreign server rejected";
        let parent =
            std::env::var_os(CHILD).map(|pid| pid.to_str().unwrap().parse::<u32>().unwrap());
        if let Some(package) = aegis_audit::pipe::current_app_container_sid().unwrap() {
            let pid = parent.unwrap_or_else(std::process::id);
            let name = format!(r"\\.\pipe\LOCAL\AegisOS.Control.Test.{pid}");
            assert!(CONTAINER_PIPE.set((name, package)).is_ok());
        }
        if parent.is_some() {
            let result = activate(DEFAULT_CONTROL_PIPE_NAME, "test-id", "test-secret", binding);
            let Err(error) = result else {
                panic!("unexpected cross-process activation");
            };
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(error.to_string(), "unverified control pipe server");
            println!("{VERIFIED}");
            return;
        }

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "aegisos-local-control-{nonce}-{}",
            std::process::id()
        ));
        fs::create_dir(&directory).unwrap();
        let issued = {
            let mut approvals = ApprovalStore::load(&directory).unwrap();
            approvals
                .issue_persisted(binding.clone(), now_unix_ms(), 60_000)
                .unwrap()
        };
        let sessions = Arc::new(MutationSessionStore::new(&directory, &sid).unwrap());
        let server = start(Arc::clone(&sessions), sid).unwrap();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "local_control::tests::local_control_pipe_accepts_same_user_and_keeps_session_secret_out_of_disk",
                "--nocapture",
            ])
            .env(CHILD, std::process::id().to_string())
            .output()
            .unwrap();
        // There is only one pipe instance. Once the next connection opens,
        // the server has finished reading the child's connection.
        let next = connect_pipe(DEFAULT_CONTROL_PIPE_NAME).unwrap();
        let child_bytes = CONTROL_BYTES_READ.load(Ordering::SeqCst);
        drop(next);
        let wrong = activate(
            DEFAULT_CONTROL_PIPE_NAME,
            &issued.id,
            "wrong",
            binding.clone(),
        );
        let error = wrong.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(error.to_string(), "approval_secret_invalid");
        let receipt = activate(
            DEFAULT_CONTROL_PIPE_NAME,
            &issued.id,
            &issued.secret,
            binding,
        )
        .unwrap();
        assert!(!receipt.session_id.is_empty());
        assert_eq!(sessions.active_session_count(), 1);
        drop(server);
        fs::remove_dir_all(directory).unwrap();
        assert_eq!(
            child_bytes, 0,
            "the server received data before verification"
        );
        assert!(CONTROL_BYTES_READ.load(Ordering::SeqCst) > 0);
        assert!(
            child.status.success() && String::from_utf8_lossy(&child.stdout).contains(VERIFIED),
            "same-user child did not verify rejection of a foreign server"
        );
    }
}
