//! Authenticated append-only local named-pipe protocol.
#[cfg(windows)]
mod app_container;
#[cfg(windows)]
mod overlapped;
#[cfg(windows)]
use crate::AuditStore;
use aegis_core::{AuditEvent, AuditSink};
#[cfg(windows)]
pub use app_container::current_app_container_sid;
#[cfg(windows)]
use serde::{Deserialize, Serialize};
use std::io;
#[cfg(windows)]
use std::io::{Read, Write};
#[cfg(windows)]
use std::sync::{Arc, Mutex};

pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\AegisOS.Audit.v1";
#[cfg(windows)]
const LOCAL_PREFIX: &str = r"\\.\pipe\LOCAL\";
/// The container may exchange data and inspect the pipe handle. Generic
/// write would also include FILE_CREATE_PIPE_INSTANCE.
#[cfg(windows)]
pub const LOCAL_CLIENT_ACCESS: u32 = {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_DATA, SYNCHRONIZE,
    };
    FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE
};
#[cfg(windows)]
const PROTOCOL_VERSION: u8 = 1;
#[cfg(windows)]
const MAX_FRAME_BYTES: usize = 64 * 1024;
const IO_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);
#[cfg(windows)]
const ACK_BYTE: u8 = 0xA5;

/// Authorization and completion often arrive back to back on separate
/// connections. Retry promptly during handoff, then return to the idle
/// interval instead of polling at a high rate while the pipe is quiet.
#[cfg(any(windows, test))]
struct PipeBackoff {
    delay_ms: u64,
    idle_ms: u64,
}

#[cfg(any(windows, test))]
impl PipeBackoff {
    fn new(idle_ms: u64) -> Self {
        Self {
            delay_ms: 1,
            idle_ms,
        }
    }

    fn next_delay(&mut self) -> std::time::Duration {
        let delay = self.delay_ms;
        self.delay_ms = (delay * 2).min(self.idle_ms);
        std::time::Duration::from_millis(delay)
    }
}

#[cfg(windows)]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppendRequest {
    version: u8,
    event: AuditEvent,
}

#[cfg(windows)]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppendResponse {
    ok: bool,
    sequence: u64,
    error: Option<String>,
}

pub struct BrokerAuditClient {
    #[cfg(windows)]
    pipe_name: String,
    #[cfg(windows)]
    connect_timeout: std::time::Duration,
}

impl BrokerAuditClient {
    pub fn new(pipe_name: impl Into<String>) -> Self {
        Self::with_connect_timeout(pipe_name, IO_DEADLINE)
    }

    /// Limit retries while opening a missing or busy pipe. This never
    /// resends an append or changes how an acknowledgement is validated.
    pub fn with_connect_timeout(
        pipe_name: impl Into<String>,
        timeout: std::time::Duration,
    ) -> Self {
        #[cfg(windows)]
        {
            Self {
                pipe_name: pipe_name.into(),
                connect_timeout: timeout.min(IO_DEADLINE),
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (pipe_name, timeout);
            Self {}
        }
    }

    #[cfg(windows)]
    pub fn check_available(&self) -> io::Result<()> {
        let _pipe = connect_pipe(&self.pipe_name, self.connect_timeout)?;
        Ok(())
    }

    #[cfg(not(windows))]
    pub fn check_available(&self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows audit broker pipe is unavailable on this platform",
        ))
    }

    #[cfg(windows)]
    fn append_over_pipe(&self, event: &AuditEvent) -> io::Result<()> {
        #[cfg(feature = "soak-timings")]
        let started = std::time::Instant::now();
        let mut pipe = connect_pipe(&self.pipe_name, self.connect_timeout)?;
        #[cfg(feature = "soak-timings")]
        let connected = started.elapsed();
        let request = serde_json::to_vec(&AppendRequest {
            version: PROTOCOL_VERSION,
            event: event.clone(),
        })
        .map_err(io::Error::other)?;
        if request.len() > MAX_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "audit IPC frame exceeds limit",
            ));
        }
        pipe.write_all(&(request.len() as u32).to_le_bytes())?;
        pipe.write_all(&request)?;
        pipe.flush()?;
        let mut length = [0_u8; 4];
        pipe.read_exact(&mut length)?;
        let response_len = u32::from_le_bytes(length) as usize;
        if response_len == 0 || response_len > 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid audit broker response length",
            ));
        }
        let mut response = vec![0_u8; response_len];
        pipe.read_exact(&mut response)?;
        let response: AppendResponse = serde_json::from_slice(&response).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid audit broker response")
        })?;
        pipe.write_all(&[ACK_BYTE])?;
        #[cfg(feature = "soak-timings")]
        let _ = writeln!(
            io::stdout(),
            "soak_pipe_us={} {}",
            connected.as_micros(),
            started.elapsed().saturating_sub(connected).as_micros(),
        );
        if !response.ok {
            return Err(io::Error::other(
                response
                    .error
                    .unwrap_or_else(|| "audit broker rejected append".into()),
            ));
        }
        Ok(())
    }
}

impl AuditSink for BrokerAuditClient {
    fn append(&self, event: &AuditEvent) -> io::Result<()> {
        #[cfg(windows)]
        {
            self.append_over_pipe(event)
        }
        #[cfg(not(windows))]
        {
            let _ = event;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Windows audit broker pipe is unavailable on this platform",
            ))
        }
    }
}

#[cfg(windows)]
fn connect_pipe(name: &str, timeout: std::time::Duration) -> io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY};

    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true);
    if name.starts_with(LOCAL_PREFIX) {
        options.access_mode(LOCAL_CLIENT_ACCESS);
    }
    let deadline = std::time::Instant::now() + timeout;
    let mut retry = PipeBackoff::new(10);
    loop {
        match options.open(name) {
            Ok(file) => return Ok(file),
            Err(error)
                if matches!(
                    error.raw_os_error().map(|code| code as u32),
                    Some(ERROR_FILE_NOT_FOUND | ERROR_PIPE_BUSY)
                ) =>
            {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    return Err(error);
                }
                std::thread::sleep(retry.next_delay().min(remaining));
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(windows)]
pub fn serve_named_pipe(
    store: Arc<Mutex<AuditStore>>,
    pipe_name: &str,
    client_sid: &str,
    stop: Arc<std::sync::atomic::AtomicBool>,
) -> io::Result<()> {
    serve_pipe(store, pipe_name, client_sid, stop, PipeMode::Standard)
}

/// Only a console broker explicitly using the LOCAL namespace can serve its
/// own AppContainer. The service and the default audit endpoint stay unchanged.
#[cfg(windows)]
pub fn serve_console_named_pipe(
    store: Arc<Mutex<AuditStore>>,
    pipe_name: &str,
    client_sid: &str,
) -> io::Result<()> {
    serve_pipe(
        store,
        pipe_name,
        client_sid,
        Arc::new(std::sync::atomic::AtomicBool::new(false)),
        PipeMode::Console,
    )
}

#[cfg(windows)]
enum PipeMode {
    Standard,
    Console,
}

#[cfg(windows)]
fn pipe_sddl(mode: PipeMode, pipe_name: &str, client_sid: &str) -> io::Result<String> {
    if !valid_sid(client_sid) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid configured client SID",
        ));
    }
    let mut sddl = format!("D:P(A;;GA;;;SY)(A;;GRGW;;;{client_sid})");
    if matches!(mode, PipeMode::Console) && pipe_name.starts_with(LOCAL_PREFIX) {
        if let Some(sid) = current_app_container_sid()? {
            sddl.push_str(&format!("(A;;0x{LOCAL_CLIENT_ACCESS:08x};;;{sid})"));
        }
    }
    Ok(sddl)
}

#[cfg(windows)]
fn serve_pipe(
    store: Arc<Mutex<AuditStore>>,
    pipe_name: &str,
    client_sid: &str,
    stop: Arc<std::sync::atomic::AtomicBool>,
    mode: PipeMode,
) -> io::Result<()> {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use std::ptr::null_mut;
    use std::sync::atomic::Ordering;
    use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX};
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    let sddl = pipe_sddl(mode, pipe_name, client_sid)?;
    if stop.load(Ordering::SeqCst) {
        return Ok(());
    }
    let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(Some(0)).collect();
    let name: Vec<u16> = pipe_name.encode_utf16().chain(Some(0)).collect();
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

    // Keep the same local instance and ACL across clients. Windows can
    // signal the next connection immediately after the previous disconnect.
    // SAFETY: both the name and security descriptor live through creation.
    let raw = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            (MAX_FRAME_BYTES + 4) as u32,
            (MAX_FRAME_BYTES + 4) as u32,
            0,
            &security,
        )
    };
    let pipe = if raw == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: this is the sole owner of the new pipe handle.
        Ok(unsafe { OwnedHandle::from_raw_handle(raw) })
    };
    // SAFETY: the descriptor was allocated by the conversion above.
    unsafe { LocalFree(descriptor) };
    let mut server = overlapped::Server::new(pipe?, &stop)?;
    while !stop.load(Ordering::SeqCst) {
        if server.connect()? {
            if let Err(error) = handle_client(&mut server, &store) {
                // Isolate protocol and acknowledgement failures. A storage
                // failure still stops the service and prevents more appends.
                if is_fatal_client_error(&error) {
                    return Err(error);
                }
            }
        }
        server.disconnect()?;
    }
    Ok(())
}

#[cfg(windows)]
fn handle_client(
    pipe: &mut overlapped::Server<'_>,
    store: &Arc<Mutex<AuditStore>>,
) -> io::Result<()> {
    let mut length = [0_u8; 4];
    pipe.read_exact(&mut length)?;
    let frame_len = u32::from_le_bytes(length) as usize;
    if frame_len == 0 || frame_len > MAX_FRAME_BYTES {
        return write_response_and_ack(
            pipe,
            &AppendResponse {
                ok: false,
                sequence: 0,
                error: Some("invalid_frame_length".into()),
            },
        );
    }
    let mut bytes = vec![0_u8; frame_len];
    pipe.read_exact(&mut bytes)?;
    let request: AppendRequest = match serde_json::from_slice::<AppendRequest>(&bytes) {
        Ok(request) if request.version == PROTOCOL_VERSION => request,
        _ => {
            return write_response_and_ack(
                pipe,
                &AppendResponse {
                    ok: false,
                    sequence: 0,
                    error: Some("invalid_request".into()),
                },
            );
        }
    };
    let mut guard = store
        .lock()
        .map_err(|_| io::Error::other("audit store mutex poisoned"))?;
    match guard.append(&request.event) {
        Ok(()) => write_response_and_ack(
            pipe,
            &AppendResponse {
                ok: true,
                sequence: guard.sequence(),
                error: None,
            },
        ),
        Err(error) => {
            let _ = write_response_and_ack(
                pipe,
                &AppendResponse {
                    ok: false,
                    sequence: 0,
                    error: Some(error.to_string()),
                },
            );
            Err(io::Error::other(format!(
                "audit storage append failed: {error}"
            )))
        }
    }
}

#[cfg(windows)]
fn write_response_and_ack(
    pipe: &mut overlapped::Server<'_>,
    response: &AppendResponse,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(response).map_err(io::Error::other)?;
    let mut frame = (bytes.len() as u32).to_le_bytes().to_vec();
    frame.extend_from_slice(&bytes);
    pipe.write_all(&frame)?;
    let mut ack = [0_u8; 1];
    pipe.read_exact(&mut ack)?;
    if ack[0] != ACK_BYTE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid audit IPC acknowledgement",
        ));
    }
    Ok(())
}

// The opt-in managed journal uses a separate nonblocking pipe protocol.
#[cfg(all(windows, feature = "managed-journal"))]
pub(crate) fn pipe_read_exact(
    handle: windows_sys::Win32::Foundation::HANDLE,
    buffer: &mut [u8],
    stop: &Arc<std::sync::atomic::AtomicBool>,
) -> io::Result<bool> {
    use windows_sys::Win32::Foundation::{ERROR_BROKEN_PIPE, ERROR_NO_DATA, GetLastError};
    use windows_sys::Win32::Storage::FileSystem::ReadFile;
    let deadline = std::time::Instant::now() + IO_DEADLINE;
    let mut retry = PipeBackoff::new(5);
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
        if ok != 0 && read != 0 {
            offset += read as usize;
            continue;
        }
        if ok == 0 {
            match unsafe { GetLastError() } {
                ERROR_NO_DATA => {}
                ERROR_BROKEN_PIPE => return Ok(false),
                code => return Err(io::Error::from_raw_os_error(code as i32)),
            }
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "audit IPC read deadline exceeded",
            ));
        }
        std::thread::sleep(retry.next_delay());
    }
    Ok(true)
}

#[cfg(any(windows, test))]
fn is_fatal_client_error(error: &io::Error) -> bool {
    error
        .to_string()
        .starts_with("audit storage append failed:")
}

#[cfg(windows)]
fn valid_sid(value: &str) -> bool {
    value.len() <= 184
        && value.strip_prefix("S-").is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_retries_start_fast_and_settle_at_the_idle_interval() {
        for (idle, expected) in [
            (5, [1, 2, 4, 5, 5, 5, 5]),
            (10, [1, 2, 4, 8, 10, 10, 10]),
            (20, [1, 2, 4, 8, 16, 20, 20]),
        ] {
            let mut wait = PipeBackoff::new(idle);
            for ms in expected {
                assert_eq!(wait.next_delay(), std::time::Duration::from_millis(ms));
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn shutdown_drains_an_idle_connect_or_an_incomplete_frame() {
        use std::io::Write;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        // Exercise the real stop flag without installing a Windows service.
        for stalled in [false, true] {
            let label = format!(
                "aegis-audit-stop-{}-{}",
                std::process::id(),
                getrandom::u64().unwrap()
            );
            let path = std::env::temp_dir().join(&label);
            std::fs::create_dir(&path).unwrap();
            let store = Arc::new(Mutex::new(AuditStore::open(&path, [0x31; 32]).unwrap()));
            let stop = Arc::new(AtomicBool::new(false));
            let pipe = format!("{LOCAL_PREFIX}{label}");
            let sid = crate::identity::current_process_sid().unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            let worker = {
                let flag = Arc::clone(&stop);
                let log = Arc::clone(&store);
                let name = pipe.clone();
                std::thread::spawn(move || {
                    let result = serve_pipe(log, &name, &sid, flag, PipeMode::Console);
                    tx.send(result).unwrap();
                })
            };
            let mut client = connect_pipe(&pipe, IO_DEADLINE).unwrap();
            let held = if stalled {
                client.write_all(&[4]).unwrap();
                Some(client)
            } else {
                drop(client);
                None
            };
            // Keep an incomplete body open past shutdown. Waiting for its
            // five-second I/O timeout instead of cancellation fails this test.
            std::thread::sleep(Duration::from_millis(100));
            stop.store(true, Ordering::SeqCst);
            rx.recv_timeout(Duration::from_secs(2)).unwrap().unwrap();
            worker.join().unwrap();
            drop(held);
            assert_eq!(store.lock().unwrap().sequence(), 0);
            drop(store);
            std::fs::remove_dir_all(path).unwrap();
        }
    }

    #[cfg(windows)]
    #[test]
    fn container_permissions_are_limited_to_local_console_clients() {
        use windows_sys::Win32::Storage::FileSystem::FILE_CREATE_PIPE_INSTANCE;

        let user = "S-1-5-21-100";
        let local = r"\\.\pipe\LOCAL\AegisOS.Audit.Test";
        let unchanged = format!("D:P(A;;GA;;;SY)(A;;GRGW;;;{user})");
        for (mode, name) in [
            (PipeMode::Standard, DEFAULT_PIPE_NAME),
            (PipeMode::Standard, local),
            (PipeMode::Console, DEFAULT_PIPE_NAME),
            (PipeMode::Console, r"\\.\pipe\LOCAL-other"),
        ] {
            assert_eq!(pipe_sddl(mode, name, user).unwrap(), unchanged);
        }
        assert_eq!(LOCAL_CLIENT_ACCESS & FILE_CREATE_PIPE_INSTANCE, 0);
        let expected = match current_app_container_sid().unwrap() {
            Some(sid) => format!("{unchanged}(A;;0x00100083;;;{sid})"),
            None => unchanged,
        };
        assert!(pipe_sddl(PipeMode::Console, local, user).unwrap() == expected);
    }

    #[test]
    fn client_protocol_errors_are_nonfatal_but_storage_failures_are_fatal() {
        let protocol_error = io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid audit IPC acknowledgement",
        );
        assert!(!is_fatal_client_error(&protocol_error));

        let storage_error =
            io::Error::other("audit storage append failed: checkpoint authentication failed");
        assert!(is_fatal_client_error(&storage_error));
    }
}
